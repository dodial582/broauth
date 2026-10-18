//! Internal adversarial audit, Track 3: DPoP boundary cases beyond what
//! `dpop_negative_matrix_live_docker.rs` already covers live against
//! Docker (wrong htm/htu/key, same-proof replay, stale/too-old iat,
//! truncated proof, token/key mismatch) - future `iat`, a structurally
//! valid key on the wrong curve, and jti reuse *across two different
//! users' sessions* specifically (the schema uses a single global PRIMARY
//! KEY on `jti` with no per-user scoping - this proves that's actually
//! enforced, not just schema-shaped that way).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{
    client_login_finish, client_login_start, client_register_finish, client_register_start,
};
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use rand_core::RngCore;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

mod common;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn random_jti() -> String {
    let mut bytes = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Real proof construction with fully controllable claims, mirroring
/// `broauth_token::dpop::create_dpop_proof`'s exact wire format (real
/// Ed25519 signing) but letting the caller override `iat`/`jti`, which
/// the public helper generates internally and can't be forced.
fn build_proof(key: &SigningKey, htm: &str, htu: &str, iat: u64, jti: &str, ath: &str) -> String {
    let x = b64(key.verifying_key().as_bytes());
    let header = json!({
        "alg": "EdDSA", "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x},
    });
    let payload = json!({"htm": htm, "htu": htu, "iat": iat, "jti": jti, "ath": ath});
    let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
    let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
    let signature = key.sign(format!("{header_b64}.{payload_b64}").as_bytes());
    format!("{header_b64}.{payload_b64}.{}", b64(&signature.to_bytes()))
}

/// Same wire format, but the embedded `jwk` claims a different curve
/// (`X25519` - itself a real, valid OKP-family curve name, just not the
/// one `verify_dpop_proof` requires) while the signature is still real
/// Ed25519 over the same key bytes. Tests whether the curve name is
/// actually checked, or only the key-type/signature-validity are.
fn build_proof_wrong_curve(key: &SigningKey, htm: &str, htu: &str, crv: &str, ath: &str) -> String {
    let x = b64(key.verifying_key().as_bytes());
    let header = json!({
        "alg": "EdDSA", "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": crv, "x": x},
    });
    let payload = json!({"htm": htm, "htu": htu, "iat": now(), "jti": random_jti(), "ath": ath});
    let header_b64 = b64(&serde_json::to_vec(&header).unwrap());
    let payload_b64 = b64(&serde_json::to_vec(&payload).unwrap());
    let signature = key.sign(format!("{header_b64}.{payload_b64}").as_bytes());
    format!("{header_b64}.{payload_b64}.{}", b64(&signature.to_bytes()))
}

async fn test_state(pool: PgPool) -> (AppState, common::SignerGuard) {
    let (issuer, http_client, signers) = common::spawn_test_issuer().await;
    (
        AppState {
            policy: Default::default(),
            pool,
            issuer: Arc::new(issuer),
            issuer_url: "https://broauth.test".to_string(),
            revocation_feed_token: None,
            feed_watermark: Default::default(),
            resource_servers: Default::default(),
            http_client,
            at_rest_identity: Arc::new(age::x25519::Identity::generate()),
            dpop_validity_seconds: 60,
            dpop_prune_interval_seconds: 300,
            trusted_proxy_ips: Arc::new(Vec::new()),
            trusted_proxy_hops: 1,
            cors_allowed_origins: Arc::new(Vec::new()),
            rate_limits: broauth_server::rate_limit::RateLimitConfig::default(),
        },
        signers,
    )
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    dpop: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    send_bearer(app, method, path, dpop, None, body).await
}

/// Same as `send`, plus an `Authorization: DPoP <token>` header when
/// `bearer` is `Some` - required by `AuthenticatedSession` since the
/// `ath`-binding fix (docs/DESIGN_DELTA.md).
async fn send_bearer(
    app: &Router,
    method: &str,
    path: &str,
    dpop: Option<&str>,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(proof) = dpop {
        builder = builder.header("DPoP", proof);
    }
    if let Some(token) = bearer {
        builder = builder.header("Authorization", format!("DPoP {token}"));
    }
    let request = match body {
        Some(json_body) => builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&json_body).unwrap()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json_body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, json_body)
}

/// Registers and logs in a real account, returning `(session_id, dpop_key)` -
/// the real access token and the real DPoP key the resulting session is
/// bound to.
async fn real_session(app: &Router, email: &str) -> (String, SigningKey) {
    let mut rng = rand::rngs::OsRng;
    let password = b"a-fine-real-password-9!";
    let (msg1, client_state) = client_register_start(&mut rng, password).unwrap();
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/register/start",
        None,
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let registration_id = body["registration_id"].as_str().unwrap();
    let msg2 = URL_SAFE_NO_PAD
        .decode(body["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (msg3, _export_key) =
        client_register_finish(&mut rng, client_state, password, &msg2).unwrap();
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/register/finish",
        None,
        Some(json!({
            "registration_id": registration_id,
            "opaque_message3": b64(&msg3),
            "device_pk": b64(&random_key().verifying_key().to_bytes()),
            "claims": {},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");

    let (login_msg1, login_state) = client_login_start(&mut rng, password).unwrap();
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/login/start",
        None,
        Some(json!({ "email": email, "opaque_message1": b64(&login_msg1) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let login_id = body["login_id"].as_str().unwrap().to_string();
    let login_msg2 = URL_SAFE_NO_PAD
        .decode(body["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (login_msg3, _session_key, _export_key) =
        client_login_finish(&mut rng, login_state, password, &login_msg2).unwrap();
    let dpop_key = random_key();
    // No access token exists yet at this point in the flow - `ath` is not
    // checked by `login/finish` (only `AuthenticatedSession` checks it),
    // so an empty value here is inert, not a shortcut.
    let proof = build_proof(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/login/finish",
        now(),
        &random_jti(),
        "",
    );
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(&proof),
        Some(json!({ "login_id": login_id, "opaque_message3": b64(&login_msg3) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let session_id = body["session_id"].as_str().unwrap().to_string();
    (session_id, dpop_key)
}

#[sqlx::test]
async fn dpop_proof_with_future_iat_is_rejected(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let (session_id, key) = real_session(&app, "future-iat@example.com").await;
    let ath = broauth_token::access_token_hash(&session_id);

    // 1 hour in the future - unambiguously not "fresh", the opposite edge
    // from the already-covered "too old" case.
    let future_iat = now() + 3600;
    let proof = build_proof(
        &key,
        "GET",
        "https://broauth.test/v1/me",
        future_iat,
        &random_jti(),
        &ath,
    );
    let (status, _) =
        send_bearer(&app, "GET", "/v1/me", Some(&proof), Some(&session_id), None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a DPoP proof claiming a future iat must be rejected, not treated as fresh"
    );
    Ok(())
}

#[sqlx::test]
async fn dpop_proof_with_unrepresentable_iat_is_rejected_without_panicking(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let (session_id, key) = real_session(&app, "oversized-iat@example.com").await;
    let ath = broauth_token::access_token_hash(&session_id);
    let proof = build_proof(
        &key,
        "GET",
        "https://broauth.test/v1/me",
        i64::MAX as u64 + 1,
        &random_jti(),
        &ath,
    );
    let (status, _) =
        send_bearer(&app, "GET", "/v1/me", Some(&proof), Some(&session_id), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

/// Invalid signed timestamps must be rejected before the real Postgres replay
/// repository records their JTI. A newly signed, fresh proof may reuse it.
#[sqlx::test]
async fn invalid_iat_does_not_consume_replay_jti(pool: PgPool) -> sqlx::Result<()> {
    let replay_pool = pool.clone();
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let (session_id, key) = real_session(&app, "invalid-iat-replay@example.com").await;
    let ath = broauth_token::access_token_hash(&session_id);
    let jti = random_jti();

    let invalid = build_proof(
        &key,
        "GET",
        "https://broauth.test/v1/me",
        i64::MAX as u64 + 1,
        &jti,
        &ath,
    );
    let (status, _) = send_bearer(
        &app,
        "GET",
        "/v1/me",
        Some(&invalid),
        Some(&session_id),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let recorded: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dpop_jti_replay WHERE jti = $1")
        .bind(&jti)
        .fetch_one(&replay_pool)
        .await?;
    assert_eq!(recorded, 0, "rejected invalid iat must not consume its jti");

    let valid = build_proof(&key, "GET", "https://broauth.test/v1/me", now(), &jti, &ath);
    let (status, _) =
        send_bearer(&app, "GET", "/v1/me", Some(&valid), Some(&session_id), None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "fresh proof using the jti must succeed"
    );

    let recorded: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dpop_jti_replay WHERE jti = $1")
        .bind(&jti)
        .fetch_one(&replay_pool)
        .await?;
    assert_eq!(recorded, 1, "the valid proof must consume the jti once");
    Ok(())
}

#[sqlx::test]
async fn dpop_proof_on_wrong_curve_is_rejected(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let (session_id, key) = real_session(&app, "wrong-curve@example.com").await;
    let ath = broauth_token::access_token_hash(&session_id);

    for crv in ["X25519", "P-256", "secp256k1", ""] {
        let proof = build_proof_wrong_curve(&key, "GET", "https://broauth.test/v1/me", crv, &ath);
        let (status, _) =
            send_bearer(&app, "GET", "/v1/me", Some(&proof), Some(&session_id), None).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a DPoP proof with jwk.crv = {crv:?} (structurally valid JWS, real signature, \
             wrong curve name) must be rejected"
        );
    }
    Ok(())
}

/// The real question: does the global `jti` PRIMARY KEY (no per-user
/// scoping in the schema) actually behave as "any reuse of this jti value
/// by anyone is a replay," or is there some code-level scoping that
/// would make this schema-level global-ness irrelevant. Proven directly:
/// user A's real jti, replayed by user B against user B's own valid
/// session's key.
#[sqlx::test]
async fn jti_reuse_across_different_users_is_rejected(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let (session_id_a, key_a) = real_session(&app, "victim-a@example.com").await;
    let (session_id_b, key_b) = real_session(&app, "attacker-b@example.com").await;

    let shared_jti = random_jti();

    // User A legitimately uses this jti first.
    let ath_a = broauth_token::access_token_hash(&session_id_a);
    let proof_a = build_proof(
        &key_a,
        "GET",
        "https://broauth.test/v1/me",
        now(),
        &shared_jti,
        &ath_a,
    );
    let (status_a, _) = send_bearer(
        &app,
        "GET",
        "/v1/me",
        Some(&proof_a),
        Some(&session_id_a),
        None,
    )
    .await;
    assert_eq!(
        status_a,
        StatusCode::OK,
        "user A's own first use of their own jti must succeed"
    );

    // User B, a completely different account with their own valid
    // session and their own valid key, tries to reuse the *same* jti
    // value A already used - a real proof, correctly signed by B's own
    // key and carrying B's own correct `ath`, everything valid except the
    // jti collides with A's.
    let ath_b = broauth_token::access_token_hash(&session_id_b);
    let proof_b = build_proof(
        &key_b,
        "GET",
        "https://broauth.test/v1/me",
        now(),
        &shared_jti,
        &ath_b,
    );
    let (status_b, _) = send_bearer(
        &app,
        "GET",
        "/v1/me",
        Some(&proof_b),
        Some(&session_id_b),
        None,
    )
    .await;
    assert_eq!(
        status_b,
        StatusCode::UNAUTHORIZED,
        "SECURITY FINDING would be here if this passed: a different user's own, otherwise \
         entirely valid DPoP proof must still be rejected if its jti was already used by ANY \
         session, not just checked per-user"
    );
    Ok(())
}
