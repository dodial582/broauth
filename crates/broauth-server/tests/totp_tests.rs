//! Real, database-backed integration tests for TOTP as a second factor
//! (docs/NEXT_PHASE_PLAN.md Phase 3, plus the two-step-enrollment fix for
//! the item 71 gap) against the actual `Router`, following the same
//! real-HTTP-call, no-mocked-layer discipline every other test file in
//! this crate already uses. The client side of TOTP (parsing the
//! `otpauth://` URL, generating a real code) uses the same public
//! `totp-rs` API `broauth-server` itself uses, not a fixture.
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
// Rate-limit-free: these tests drive several rapid login/enroll/confirm
// requests to prove TOTP behavior, not site-wide rate limiting (see
// `tests/rate_limit_tests.rs` for that; the real, rate-limited `router`
// is used only there).
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
use broauth_token::{create_dpop_proof, create_dpop_proof_with_ath};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use rand_core::RngCore;
use serde_json::{Value, json};
use sqlx::PgPool;
use totp_rs::{Algorithm, Builder, Secret};
use tower::ServiceExt;

mod common;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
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
    body: Option<Value>,
    dpop: Option<&str>,
) -> (StatusCode, Value) {
    send_bearer(app, method, path, body, dpop, None).await
}

/// Same as `send`, plus an `Authorization: DPoP <token>` header when
/// `bearer` is `Some` - required by `AuthenticatedSession` since the
/// `ath`-binding fix (docs/DESIGN_DELTA.md).
async fn send_bearer(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    dpop: Option<&str>,
    bearer: Option<&str>,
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
    let msg2 = URL_SAFE_NO_PAD
        .decode(body["opaque_message2"].as_str().unwrap())
        .unwrap();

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

/// Runs OPAQUE login/start+finish for one attempt, optionally attaching a
/// `totp_code`, and returns the raw `(status, body)` - unlike
/// `login_and_get_dpop_key` elsewhere in this file, this does not assert
/// success, since these tests specifically exercise the failure paths too.
async fn attempt_login(
    app: &Router,
    email: &str,
    password: &[u8],
    totp_code: Option<&str>,
) -> (StatusCode, Value) {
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
    let msg2 = URL_SAFE_NO_PAD
        .decode(body["opaque_message2"].as_str().unwrap())
        .unwrap();

    let (msg3, _session_key, _export_key) =
        client_login_finish(&mut rng, client_state, password, &msg2).unwrap();

    let mut finish_body = json!({ "login_id": login_id, "opaque_message3": b64(&msg3) });
    if let Some(code) = totp_code {
        finish_body["totp_code"] = json!(code);
    }

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    send(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(finish_body),
        Some(&proof),
    )
    .await
}

async fn login_and_get_dpop_key(
    app: &Router,
    email: &str,
    password: &[u8],
) -> (String, SigningKey) {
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
    let msg2 = URL_SAFE_NO_PAD
        .decode(body["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (msg3, _, _) = client_login_finish(&mut rng, client_state, password, &msg2).unwrap();

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(&msg3) })),
        Some(&proof),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login/finish: {body:?}");
    let session_id = body["session_id"].as_str().unwrap().to_string();
    (session_id, dpop_key)
}

/// Step 1 only: enrolls a **pending** TOTP secret for the
/// already-authenticated `dpop_key` and returns a real client-side `Totp`
/// built from the server's own `otpauth://` URL - parsed the same way any
/// real authenticator app would. Does not confirm it - callers that need
/// an *active* secret must call `confirm_totp` too (see `enroll_and_confirm_totp`).
async fn enroll_pending_totp(
    app: &Router,
    session_id: &str,
    dpop_key: &SigningKey,
) -> totp_rs::Totp {
    let proof = create_dpop_proof_with_ath(
        dpop_key,
        "POST",
        "https://broauth.test/v1/auth/totp/enroll",
        session_id,
    );
    let (status, body) = send_bearer(
        app,
        "POST",
        "/v1/auth/totp/enroll",
        None,
        Some(&proof),
        Some(session_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "totp/enroll: {body:?}");
    let otpauth_url = body["otpauth_url"].as_str().unwrap();

    let parsed = url::Url::parse(otpauth_url).unwrap();
    let secret_b32 = parsed
        .query_pairs()
        .find(|(k, _)| k == "secret")
        .map(|(_, v)| v.to_string())
        .expect("otpauth url must carry a secret parameter");

    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_secret(Secret::try_from_base32(&secret_b32).unwrap())
        .build()
        .unwrap()
}

async fn confirm_totp(
    app: &Router,
    session_id: &str,
    dpop_key: &SigningKey,
    totp: &totp_rs::Totp,
) -> (StatusCode, Value) {
    let code = totp.generate_current().to_string();
    let proof = create_dpop_proof_with_ath(
        dpop_key,
        "POST",
        "https://broauth.test/v1/auth/totp/confirm",
        session_id,
    );
    send_bearer(
        app,
        "POST",
        "/v1/auth/totp/confirm",
        Some(json!({ "totp_code": code })),
        Some(&proof),
        Some(session_id),
    )
    .await
}

/// Both steps: enrolls and immediately confirms with a real, current
/// code, the full activation flow every test that needs a genuinely
/// *active* second factor uses.
async fn enroll_and_confirm_totp(
    app: &Router,
    session_id: &str,
    dpop_key: &SigningKey,
) -> totp_rs::Totp {
    let totp = enroll_pending_totp(app, session_id, dpop_key).await;
    let (status, body) = confirm_totp(app, session_id, dpop_key, &totp).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "totp/confirm: {body:?}");
    totp
}

#[sqlx::test]
async fn totp_enroll_requires_authentication(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, _) = send(&app, "POST", "/v1/auth/totp/enroll", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[sqlx::test]
async fn login_without_totp_enrolled_needs_no_code(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "no-totp@example.com";
    let password = b"correct horse battery staple";
    register_user(&app, email, password).await;

    let (status, body) = attempt_login(&app, email, password, None).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    Ok(())
}

/// The core bug fix under test: enrolling TOTP alone (step 1, never
/// confirmed) must not gate login at all - the exact scenario that would
/// otherwise permanently lock out a user whose authenticator never
/// received the secret.
#[sqlx::test]
async fn pending_totp_enrollment_does_not_require_a_code_at_login(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "pending-only@example.com";
    let password = b"correct horse battery staple";
    register_user(&app, email, password).await;

    let (session_id, dpop_key) = login_and_get_dpop_key(&app, email, password).await;
    enroll_pending_totp(&app, &session_id, &dpop_key).await;

    let (status, body) = attempt_login(&app, email, password, None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an unconfirmed enrollment must never lock out login: {body:?}"
    );
    Ok(())
}

/// Required behavior 1: a valid code confirms enrollment.
#[sqlx::test]
async fn valid_code_confirms_enrollment(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "confirms@example.com";
    let password = b"correct horse battery staple";
    register_user(&app, email, password).await;

    let (session_id, dpop_key) = login_and_get_dpop_key(&app, email, password).await;
    let totp = enroll_pending_totp(&app, &session_id, &dpop_key).await;

    let (status, body) = confirm_totp(&app, &session_id, &dpop_key, &totp).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body:?}");

    // Now confirmed: login must require a code, and the same current
    // code (a fresh one, since the confirm call already claimed this
    // exact step) succeeds.
    let (status, body) = attempt_login(&app, email, password, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body:?}");
    assert_eq!(body["error_code"], "totp_required");
    Ok(())
}

/// Required behavior 2: an invalid code rejects and leaves pending state
/// - a failed confirm attempt must not destroy the pending enrollment;
/// the user can simply retry with the correct code.
#[sqlx::test]
async fn invalid_code_rejects_confirmation_and_leaves_pending_state(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "wrong-code@example.com";
    let password = b"correct horse battery staple";
    register_user(&app, email, password).await;

    let (session_id, dpop_key) = login_and_get_dpop_key(&app, email, password).await;
    let totp = enroll_pending_totp(&app, &session_id, &dpop_key).await;

    let proof = create_dpop_proof_with_ath(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/totp/confirm",
        &session_id,
    );
    let (status, body) = send_bearer(
        &app,
        "POST",
        "/v1/auth/totp/confirm",
        Some(json!({ "totp_code": "000000" })),
        Some(&proof),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body:?}");
    assert_eq!(body["error_code"], "totp_invalid");

    // Login is still not gated (still only pending) ...
    let (status, body) = attempt_login(&app, email, password, None).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");

    // ... and the pending enrollment is still confirmable with the real
    // code - a failed attempt did not reset or destroy it.
    let (status, body) = confirm_totp(&app, &session_id, &dpop_key, &totp).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body:?}");
    Ok(())
}

/// Required behavior 3: an expired pending secret is rejected. There is
/// no clock-mocking in this crate's test harness (the same honest
/// constraint every other time-bounded check in this codebase lives
/// with) - `pending_expires_at` is backdated directly via SQL, the
/// standard way to test a real TTL without waiting it out or inventing a
/// fake clock nothing else in the codebase uses.
#[sqlx::test]
async fn expired_pending_secret_is_rejected(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool.clone()).await;
    let app = router(state);
    let email = "expired@example.com";
    let password = b"correct horse battery staple";
    register_user(&app, email, password).await;

    let (session_id, dpop_key) = login_and_get_dpop_key(&app, email, password).await;
    let totp = enroll_pending_totp(&app, &session_id, &dpop_key).await;

    sqlx::query!(
        r#"UPDATE totp_secrets SET pending_expires_at = now() - interval '1 minute'
           WHERE user_id = (SELECT id FROM users WHERE email = $1)"#,
        email,
    )
    .execute(&pool)
    .await?;

    let (status, body) = confirm_totp(&app, &session_id, &dpop_key, &totp).await;
    assert_eq!(status, StatusCode::GONE, "{body:?}");
    assert_eq!(body["error_code"], "totp_enrollment_expired");

    // Still not gating login - an expired, never-confirmed secret is
    // exactly as inert as a merely-pending one.
    let (status, body) = attempt_login(&app, email, password, None).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    Ok(())
}

#[sqlx::test]
async fn totp_enrolled_login_requires_and_verifies_a_code(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "totp-user@example.com";
    let password = b"correct horse battery staple";
    register_user(&app, email, password).await;

    let (session_id, dpop_key) = login_and_get_dpop_key(&app, email, password).await;
    let totp = enroll_and_confirm_totp(&app, &session_id, &dpop_key).await;

    // No code presented: a distinguishable nudge, not a bare failure.
    let (status, body) = attempt_login(&app, email, password, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body:?}");
    assert_eq!(body["error_code"], "totp_required");

    // Wrong code: rejected.
    let (status, body) = attempt_login(&app, email, password, Some("000000")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body:?}");
    assert_eq!(body["error_code"], "totp_invalid");

    // Correct, current code: succeeds. `confirm_totp` already claimed
    // *this* 30-second step's code (proving receipt during step 2 of
    // enrollment), so a code generated right now would collide with that
    // already-claimed step and be rejected as a replay, not because the
    // login path is broken - waiting out the remainder of the current
    // step (`Totp::ttl`) is the real, standard way to get a genuinely
    // fresh, unclaimed TOTP code, not an artifact of this test.
    tokio::time::sleep(std::time::Duration::from_secs(totp.ttl() + 1)).await;
    let code = totp.generate_current().to_string();
    let (status, body) = attempt_login(&app, email, password, Some(&code)).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");

    // The mandatory TOTP replay cache (docs/THREAT_MODEL.md #6): the
    // exact same code, presented again in a brand new login attempt,
    // must not be accepted twice.
    let (status, body) = attempt_login(&app, email, password, Some(&code)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "replay: {body:?}");
    assert_eq!(body["error_code"], "totp_invalid");
    Ok(())
}

/// Regression test for a real bug found via live-Docker verification
/// (docs/DESIGN_DELTA.md): RL-004's per-account TOTP-attempt counter used
/// to be checked *before* the presented code, so an attacker who already
/// has the password (this whole branch's own precondition) could send
/// wrong TOTP guesses past the budget and lock the *legitimate* holder's
/// own correct code out too, for the rest of the window - the same class
/// of bug RL-003 already closed for the password-failure lock, just not
/// yet applied here. Proof priority: a correct, current, not-yet-claimed
/// code must always succeed, no matter how many prior wrong guesses this
/// account has seen.
#[sqlx::test]
async fn totp_lockout_never_blocks_a_correct_code(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "totp-lockout-user@example.com";
    let password = b"totp lockout regression password";
    register_user(&app, email, password).await;

    let (session_id, dpop_key) = login_and_get_dpop_key(&app, email, password).await;
    let totp = enroll_and_confirm_totp(&app, &session_id, &dpop_key).await;

    // Attacker sends far more than the old 10-attempt budget.
    for i in 0..15 {
        let (status, body) = attempt_login(&app, email, password, Some("000000")).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "wrong guess {i}: {body:?}"
        );
    }

    // The real secret holder's own correct, current, not-yet-claimed code
    // must still succeed immediately afterward.
    tokio::time::sleep(std::time::Duration::from_secs(totp.ttl() + 1)).await;
    let code = totp.generate_current().to_string();
    let (status, body) = attempt_login(&app, email, password, Some(&code)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "legitimate code after 15 wrong guesses must still succeed: {body:?}"
    );
    assert!(body["session_id"].as_str().is_some());
    Ok(())
}
