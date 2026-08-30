//! Real, database-backed integration tests against the actual `Router` (via
//! `tower::ServiceExt::oneshot`, no mocked layer anywhere) exercising every
//! endpoint in docs/API_DESIGN.md order, using genuine client-side
//! broauth-opaque/broauth-token calls - not hand-crafted request
//! bodies - so these tests fail if the real protocol ever stops round-
//! tripping end to end.
//!
//! One finding worth recording up front, confirmed by reading opaque-ke
//! 4.0.1's own source (`ServerLogin::builder_with_key_material`, `src/
//! opaque.rs`), because it shapes several tests below: for a nonexistent
//! account, the server *does* build its login response from a constant-
//! time-selected `ServerRegistration::dummy(...)` record - message2 is
//! genuinely indistinguishable on the wire. But an honest client's
//! `client_login_finish` still fails **locally**, before any message3 ever
//! exists, for *both* "wrong password against a real account" and "any
//! password against a dummy record" - both are the same envelope/MAC-open
//! failure client-side (confirmed empirically: an earlier version of this
//! test tried to produce a message3 for a nonexistent account via the
//! honest client API and `client_login_finish` returned `Err`, not `Ok`).
//! So there is no such thing, in this protocol, as an honest client ever
//! sending `login/finish` a message3 for a failed login at all - the
//! server-observable "credential didn't validate" case can only be
//! produced by a message3 that didn't come from the matching AKE
//! transcript (a replayed/foreign one, or a bug). The test below produces
//! exactly that: one genuine, well-formed message3 from an unrelated,
//! successful login, replayed against a fresh attempt on the real account
//! and against a fresh attempt on a nonexistent one - the two cases that
//! actually reach `login/finish` looking different on the wire but must
//! not differ in response.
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
// Rate-limit-free: this file's account-lockout test in particular drives
// more than `rate_limit::LOGIN_RATE_LIMIT` requests at the login group on
// purpose, to prove *account*-level lockout, not site-wide rate limiting
// (see `tests/rate_limit_tests.rs` for that; the real, rate-limited
// `router` is used only there).
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
use broauth_token::create_dpop_proof;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use rand_core::RngCore;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

mod common;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
}

/// A fresh, throwaway Ed25519 key from a 32-byte OS-random seed. Kept
/// deliberately independent of the workspace's pinned `rand = "0.8"` /
/// ed25519-dalek's newer rand_core requirement (see Cargo.toml's dev-
/// dependency comment) - `from_bytes` sidesteps that version split entirely.
fn random_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

async fn test_state(pool: PgPool) -> (AppState, common::SignerGuard) {
    let (issuer, http_client, signers) = common::spawn_test_issuer().await;
    (
        AppState {
            pool,
            issuer: Arc::new(issuer),
            issuer_url: "https://broauth.test".to_string(),
            http_client,
            at_rest_identity: Arc::new(age::x25519::Identity::generate()),
            dpop_validity_seconds: 60,
            dpop_prune_interval_seconds: 300,
            trusted_proxy_ips: Arc::new(Vec::new()),
        },
        signers,
    )
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    dpop: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(proof) = dpop {
        builder = builder.header("DPoP", proof);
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

/// Runs a full, honest registration and returns the new `user_id`.
async fn register_user(app: &Router, email: &str, password: &[u8]) -> String {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_register_start(&mut rng, password).unwrap();
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/register/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "register/start: {body:?}");
    let registration_id = body["registration_id"].as_str().unwrap().to_string();
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());

    let (msg3, _export_key) =
        client_register_finish(&mut rng, client_state, password, &msg2).unwrap();
    let device_pk = random_signing_key().verifying_key().to_bytes();

    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/register/finish",
        Some(json!({
            "registration_id": registration_id,
            "opaque_message3": b64(&msg3),
            "device_pk": b64(&device_pk),
            "claims": {"role": "user"},
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register/finish: {body:?}");
    body["user_id"].as_str().unwrap().to_string()
}

/// Runs a full, honest login and returns `(session_id, dpop_key)`.
async fn login_user(app: &Router, email: &str, password: &[u8]) -> (String, SigningKey) {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_login_start(&mut rng, password).unwrap();
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login/start: {body:?}");
    let login_id = body["login_id"].as_str().unwrap().to_string();
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());

    let (msg3, _session_key, _export_key) =
        client_login_finish(&mut rng, client_state, password, &msg2).unwrap();

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(&dpop_key, "POST", "/v1/auth/login/finish");
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(&msg3) })),
        Some(&proof),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login/finish: {body:?}");
    (body["session_id"].as_str().unwrap().to_string(), dpop_key)
}

/// Runs one genuine, honest login to completion against a *real* account
/// and returns just the raw `opaque_message3` bytes it produced - a
/// well-formed finalization belonging to that specific attempt's own AKE
/// transcript, meant to be replayed as a "foreign" message3 against a
/// *different* login attempt (see the module doc comment on why this,
/// not a tampered byte, is the only honest way to reach the server with
/// a credential that won't validate).
async fn donor_message3(app: &Router, email: &str, password: &[u8]) -> Vec<u8> {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_login_start(&mut rng, password).unwrap();
    let (_, body) = send(
        app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
    )
    .await;
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());
    let (msg3, _, _) = client_login_finish(&mut rng, client_state, password, &msg2).unwrap();
    msg3
}

/// Starts a fresh login attempt against `email` and finishes it with
/// `message3` - which need not belong to this attempt's own transcript.
/// Real login attempts never reuse another attempt's message3; this
/// exists purely to drive `login/finish` into its "credential didn't
/// validate" path from the server's side without relying on an honest
/// client ever producing such a message (it can't - see module doc).
async fn finish_with_message3(app: &Router, email: &str, message3: &[u8]) -> (StatusCode, Value) {
    let mut rng = rand::rngs::OsRng;
    let (msg1, _client_state) =
        client_login_start(&mut rng, b"unused - only opaque_message1 shape matters").unwrap();
    let (_, body) = send(
        app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
    )
    .await;
    let login_id = body["login_id"].as_str().unwrap().to_string();

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(&dpop_key, "POST", "/v1/auth/login/finish");
    send(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(message3) })),
        Some(&proof),
    )
    .await
}

#[sqlx::test]
async fn full_register_login_me_revoke_flow_succeeds(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "alice@example.com";
    let password = b"correct horse battery staple";

    let user_id = register_user(&app, email, password).await;
    let (_session_id, dpop_key) = login_user(&app, email, password).await;

    let me_proof = create_dpop_proof(&dpop_key, "GET", "/v1/me");
    let (status, body) = send(&app, "GET", "/v1/me", None, Some(&me_proof)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user_id"], user_id);
    assert_eq!(body["email"], email);

    let revoke_proof = create_dpop_proof(&dpop_key, "POST", "/v1/token/revoke");
    let (status, _) = send(&app, "POST", "/v1/token/revoke", None, Some(&revoke_proof)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // The just-revoked session can no longer authenticate anything, even
    // with a syntactically fresh, correctly-signed DPoP proof.
    let me_proof_again = create_dpop_proof(&dpop_key, "GET", "/v1/me");
    let (status, _) = send(&app, "GET", "/v1/me", None, Some(&me_proof_again)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    Ok(())
}

#[sqlx::test]
async fn discovery_document_has_required_fields(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, body) = send(&app, "GET", "/.well-known/openid-configuration", None, None).await;
    assert_eq!(status, StatusCode::OK);

    for field in [
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "response_types_supported",
        "subject_types_supported",
        "id_token_signing_alg_values_supported",
    ] {
        assert!(
            !body[field].is_null(),
            "missing required discovery field: {field}"
        );
    }
    // The documented, deliberate non-conformance: EdDSA only, no RS256.
    assert_eq!(
        body["id_token_signing_alg_values_supported"],
        json!(["EdDSA"])
    );

    Ok(())
}

#[sqlx::test]
async fn jwks_publishes_a_valid_ed25519_okp_key(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, body) = send(&app, "GET", "/.well-known/jwks.json", None, None).await;
    assert_eq!(status, StatusCode::OK);

    let keys = body["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kty"], "OKP");
    assert_eq!(keys[0]["crv"], "Ed25519");
    assert!(keys[0]["x"].as_str().is_some());
    assert!(
        keys[0]["d"].is_null(),
        "a public JWKS entry must never include the private 'd' field"
    );

    Ok(())
}

#[sqlx::test]
async fn register_start_rejects_duplicate_email(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "erin@example.com";
    register_user(&app, email, b"some password").await;

    let mut rng = rand::rngs::OsRng;
    let (msg1, _client_state) = client_register_start(&mut rng, b"some other password").unwrap();
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/register/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
    )
    .await;

    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error_code"], "email_taken");

    Ok(())
}

#[sqlx::test]
async fn mismatched_credential_and_nonexistent_account_are_indistinguishable(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "carol@example.com";
    let password = b"a real password";
    register_user(&app, email, password).await;

    let donor = donor_message3(&app, email, password).await;

    let (status_a, body_a) = finish_with_message3(&app, email, &donor).await;
    let (status_b, body_b) = finish_with_message3(&app, "no-such-user@example.com", &donor).await;

    assert_eq!(status_a, StatusCode::UNAUTHORIZED);
    assert_eq!(status_a, status_b);
    assert_eq!(
        body_a, body_b,
        "response bodies must be byte-for-byte identical"
    );

    Ok(())
}

#[sqlx::test]
async fn dpop_proof_cannot_be_replayed(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "dave@example.com";
    let password = b"another real password";
    register_user(&app, email, password).await;
    let (_session_id, dpop_key) = login_user(&app, email, password).await;

    let proof = create_dpop_proof(&dpop_key, "GET", "/v1/me");
    let (status_first, _) = send(&app, "GET", "/v1/me", None, Some(&proof)).await;
    let (status_replayed, _) = send(&app, "GET", "/v1/me", None, Some(&proof)).await;

    assert_eq!(status_first, StatusCode::OK);
    assert_eq!(status_replayed, StatusCode::UNAUTHORIZED);

    Ok(())
}

#[sqlx::test]
async fn account_locks_after_max_failed_login_attempts(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "grace@example.com";
    let password = b"lockout test password";
    register_user(&app, email, password).await;
    let donor = donor_message3(&app, email, password).await;

    // Must match routes::login::MAX_FAILED_LOGIN_ATTEMPTS.
    for attempt in 0..5 {
        let (status, _) = finish_with_message3(&app, email, &donor).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
    }

    let (status, body) = login_finish_only(&app, email, password).await;
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body["error_code"], "account_locked");

    Ok(())
}

#[sqlx::test]
async fn delete_me_disables_account_revokes_session_and_blocks_future_login(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "frank@example.com";
    let password = b"deletable password";
    register_user(&app, email, password).await;
    let (_session_id, dpop_key) = login_user(&app, email, password).await;

    let delete_proof = create_dpop_proof(&dpop_key, "DELETE", "/v1/me");
    let (status, _) = send(&app, "DELETE", "/v1/me", None, Some(&delete_proof)).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    let me_proof = create_dpop_proof(&dpop_key, "GET", "/v1/me");
    let (status, _) = send(&app, "GET", "/v1/me", None, Some(&me_proof)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the just-deleted session must already be revoked"
    );

    let (status, body) = login_finish_only(&app, email, password).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error_code"], "account_disabled");

    Ok(())
}

/// Runs an honest login/start + login/finish (no tampering) and returns the
/// `login/finish` response directly, for tests that need to inspect an
/// error a *correct* password still produces (lockout, disabled account).
async fn login_finish_only(app: &Router, email: &str, password: &[u8]) -> (StatusCode, Value) {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_login_start(&mut rng, password).unwrap();
    let (_, body) = send(
        app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
    )
    .await;
    let login_id = body["login_id"].as_str().unwrap().to_string();
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());
    let (msg3, _, _) = client_login_finish(&mut rng, client_state, password, &msg2).unwrap();

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(&dpop_key, "POST", "/v1/auth/login/finish");
    send(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(&msg3) })),
        Some(&proof),
    )
    .await
}
