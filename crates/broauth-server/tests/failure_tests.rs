//! Release blocker B3: three deterministic failure-injection tests, real
//! database/HTTP behavior throughout, no mocked layer - the same
//! discipline every other test file in this crate already uses.
//!
//! - Test A: a real Postgres unique-constraint violation forces
//!   `routes::recovery::redeem`'s transaction to fail *before* its session
//!   revocation write - proves the recovery secret is never "consumed"
//!   (it has no such concept by design, see that function's own doc
//!   comment) and that the transaction genuinely rolls back rather than
//!   leaving orphaned rows behind (`docs/DESIGN_DELTA.md`'s atomicity
//!   entry).
//! - Test B: a real "lost device" scenario - TOTP enrolled, then recovery
//!   redeemed with a fresh device. Found and fixed a real, confirmed gap
//!   as part of writing this test (RED first, per
//!   `superpowers:test-driven-development`): `routes::recovery::redeem`
//!   did not clear the account's TOTP enrollment, so a user recovering
//!   specifically *because* they lost the device holding their
//!   authenticator would still be locked out of normal login afterward,
//!   demanding a code from the very device they just reported lost. Now
//!   closed - see `docs/DESIGN_DELTA.md`.
//! - Test C: a real 2-of-3 FROST signing ceremony against genuinely
//!   separate signer processes, with one signer's `base_url` redirected
//!   to an unreachable address *after* DKG completes - proves
//!   `credential::frost_sign_ceremony`'s failover (this same release
//!   blocker's fix for `docs/AUDIT_NOTES.md`'s previously-open
//!   "no retry/failover logic" gap) actually works against real signer
//!   processes, not just in isolation.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{
    client_login_finish, client_login_start, client_register_finish, client_register_start,
};
use broauth_server::credential::{issue_credential, verify_credential};
use broauth_server::repository::RecoverySecretRepository;
// Rate-limit-free: Test A drives a manual pre-insert plus two redeem
// attempts, Test B drives enroll/confirm/login/redeem in sequence -
// neither is testing site-wide rate limiting (see `tests/rate_limit_tests.rs`
// for that; the real, rate-limited `router` is used only there).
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
use uuid::Uuid;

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

async fn login_user(
    app: &Router,
    email: &str,
    password: &[u8],
    totp_code: Option<&str>,
) -> (StatusCode, String, SigningKey) {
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
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(finish_body),
        Some(&proof),
    )
    .await;
    let session_id = body["session_id"].as_str().unwrap_or_default().to_string();
    (status, session_id, dpop_key)
}

async fn register_recovery_secret(app: &Router, session_id: &str, dpop_key: &SigningKey) -> String {
    let proof = create_dpop_proof_with_ath(
        dpop_key,
        "POST",
        "https://broauth.test/v1/auth/recovery/register",
        session_id,
    );
    let (status, body) = send_bearer(
        app,
        "POST",
        "/v1/auth/recovery/register",
        None,
        Some(&proof),
        Some(session_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "recovery/register: {body:?}");
    body["recovery_secret"].as_str().unwrap().to_string()
}

fn redeem_body_with_device_pk(email: &str, recovery_secret: &str, device_pk: &[u8; 32]) -> Value {
    json!({
        "email": email,
        "recovery_secret": recovery_secret,
        "device_pk": b64(device_pk),
        "claims": {"role": "user"},
    })
}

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

async fn enroll_and_confirm_totp(
    app: &Router,
    session_id: &str,
    dpop_key: &SigningKey,
) -> totp_rs::Totp {
    let totp = enroll_pending_totp(app, session_id, dpop_key).await;
    let code = totp.generate_current().to_string();
    let proof = create_dpop_proof_with_ath(
        dpop_key,
        "POST",
        "https://broauth.test/v1/auth/totp/confirm",
        session_id,
    );
    let (status, body) = send_bearer(
        app,
        "POST",
        "/v1/auth/totp/confirm",
        Some(json!({ "totp_code": code })),
        Some(&proof),
        Some(session_id),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "totp/confirm: {body:?}");
    totp
}

/// **Test A** - a genuine Postgres unique-constraint violation
/// (`device_keys.device_pk` is `UNIQUE`, `migrations/0002_device_keys.sql`)
/// forces `redeem`'s `INSERT INTO device_keys` to fail - after the
/// transaction has already consumed the secret, before the
/// session-revocation write runs. Proves the rollback restores the secret
/// untouched (a second, uncolliding redeem still succeeds, and consumes it),
/// and that the failed attempt left no orphaned rows and did not revoke a
/// pre-existing active session.
#[sqlx::test]
async fn recovery_redeem_db_fault_leaves_secret_usable_and_no_partial_state(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool.clone()).await;
    let app = router(state);

    let email = "loststate@example.com";
    let password = b"correct horse battery staple";
    let user_id_str = register_user(&app, email, password).await;
    let user_id = Uuid::parse_str(&user_id_str).unwrap();

    let (login_status, session_id, dpop_key) = login_user(&app, email, password, None).await;
    assert_eq!(login_status, StatusCode::OK);
    let recovery_secret = register_recovery_secret(&app, &session_id, &dpop_key).await;

    // A pre-existing active session this failed attempt must not touch.
    let active_before: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar!(
        "SELECT revoked_at FROM sessions WHERE user_id = $1",
        user_id
    )
    .fetch_one(&pool)
    .await?;
    assert!(active_before.is_none(), "session must start active");

    // Deliberately collide with the device_pk the failing redeem attempt
    // will submit - forces the real `INSERT INTO device_keys` inside
    // `redeem`'s transaction to hit a genuine unique-constraint violation.
    let colliding_device_pk = random_signing_key().verifying_key().to_bytes();
    sqlx::query!(
        "INSERT INTO device_keys (user_id, device_pk) VALUES ($1, $2)",
        user_id,
        colliding_device_pk.as_slice(),
    )
    .execute(&pool)
    .await?;

    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/recovery/redeem",
        Some(redeem_body_with_device_pk(
            email,
            &recovery_secret,
            &colliding_device_pk,
        )),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "expected the real unique-constraint violation to surface as a database error: {body:?}"
    );

    // No partial state: exactly one device_keys row for this device_pk
    // (the one this test inserted directly, not one from the failed
    // handler), and the pre-existing session is still not revoked.
    let device_key_count: i64 = sqlx::query_scalar!(
        "SELECT count(*) FROM device_keys WHERE device_pk = $1",
        colliding_device_pk.as_slice(),
    )
    .fetch_one(&pool)
    .await?
    .unwrap_or(0);
    assert_eq!(
        device_key_count, 1,
        "transaction must not have partially inserted anything"
    );

    let credential_count: i64 = sqlx::query_scalar!(
        "SELECT count(*) FROM credentials c JOIN device_keys dk ON dk.id = c.device_key_id WHERE dk.device_pk = $1",
        colliding_device_pk.as_slice(),
    )
    .fetch_one(&pool)
    .await?
    .unwrap_or(0);
    assert_eq!(
        credential_count, 0,
        "no credential row must exist for the failed attempt"
    );

    let active_after: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar!(
        "SELECT revoked_at FROM sessions WHERE user_id = $1",
        user_id
    )
    .fetch_one(&pool)
    .await?;
    assert!(
        active_after.is_none(),
        "the failed transaction must not have revoked the pre-existing session"
    );

    // The failed attempt's consume rolled back with everything else: the
    // secret is still there, with no failed attempt recorded against it.
    let row = RecoverySecretRepository::new(&pool)
        .find_by_user_id(user_id)
        .await?
        .expect("a failed redeem must not consume the recovery secret");
    assert_eq!(row.failed_attempts, 0);
    assert!(row.locked_until.is_none());

    // So a fresh, non-colliding attempt with the *same* secret succeeds.
    let fresh_device_pk = random_signing_key().verifying_key().to_bytes();
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/recovery/redeem",
        Some(redeem_body_with_device_pk(
            email,
            &recovery_secret,
            &fresh_device_pk,
        )),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "recovery secret must still be valid: {body:?}"
    );

    // ...and, being successful, consumes it: recovery secrets are single-use.
    let row = RecoverySecretRepository::new(&pool)
        .find_by_user_id(user_id)
        .await?;
    assert!(
        row.is_none(),
        "a successful redeem must consume the recovery secret"
    );

    Ok(())
}

/// **Test B** - lost device scenario. Enrolls and confirms real TOTP,
/// then redeems recovery with a *fresh* device_pk (the lost-device
/// simulation - the account is recovered without ever proving possession
/// of the old TOTP secret, matching `redeem`'s own doc comment: recovery
/// requires no second factor). Confirms the fix: TOTP is cleared by
/// redemption, so old codes are rejected and login no longer demands one,
/// and a fresh TOTP enrollment afterward works normally.
#[sqlx::test]
async fn recovery_redeem_clears_stale_totp_from_the_lost_device(pool: PgPool) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool.clone()).await;
    let app = router(state);

    let email = "lostdevice@example.com";
    let password = b"correct horse battery staple";
    register_user(&app, email, password).await;

    let (login_status, session_id, dpop_key) = login_user(&app, email, password, None).await;
    assert_eq!(login_status, StatusCode::OK);
    let old_totp = enroll_and_confirm_totp(&app, &session_id, &dpop_key).await;
    let recovery_secret = register_recovery_secret(&app, &session_id, &dpop_key).await;

    // Confirm TOTP is actually required at login before recovery, so the
    // "cleared after recovery" assertion below is a real before/after
    // contrast, not vacuously true.
    let (status, _, _) = login_user(&app, email, password, None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "login without a code must be rejected while TOTP is active"
    );

    // The lost-device recovery itself: a fresh device_pk, no TOTP code
    // involved at all.
    let fresh_device_pk = random_signing_key().verifying_key().to_bytes();
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/recovery/redeem",
        Some(redeem_body_with_device_pk(
            email,
            &recovery_secret,
            &fresh_device_pk,
        )),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "recovery/redeem: {body:?}");

    // Old code now rejected - the confirmed secret it belonged to must be
    // gone, not just superseded.
    let stale_code = old_totp.generate_current().to_string();
    let (status, _, _) = login_user(&app, email, password, Some(&stale_code)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "TOTP must be fully cleared: a login with NO enrolled secret ignores any totp_code \
         supplied (docs/RUNBOOK.md), so this must succeed exactly as a no-TOTP login would, \
         not because the stale code coincidentally still validated"
    );

    // Fresh enrollment afterward works exactly like a first-time
    // enrollment - proves the row was actually cleared, not left in some
    // half-confirmed state that would reject a new enrollment.
    let (_, session_id2, dpop_key2) = login_user(&app, email, password, None).await;
    let new_totp = enroll_and_confirm_totp(&app, &session_id2, &dpop_key2).await;
    // `confirm_totp` already claimed this 30-second step's code (proving
    // receipt) - the same real anti-replay behavior
    // `totp_tests.rs::totp_enrolled_login_requires_and_verifies_a_code`
    // documents and waits out, not an artifact of this test.
    tokio::time::sleep(std::time::Duration::from_secs(new_totp.ttl() + 1)).await;
    let new_code = new_totp.generate_current().to_string();
    let (status, _, _) = login_user(&app, email, password, Some(&new_code)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "fresh TOTP enrollment after recovery must work normally"
    );

    Ok(())
}

/// **Test C** - a real 2-of-3 FROST signing ceremony, genuinely separate
/// signer processes, with one signer's `base_url` redirected to an
/// unreachable address *after* the real DKG ceremony already completed
/// against all three. Proves `credential::frost_sign_ceremony`'s failover
/// (this release's fix for `docs/AUDIT_NOTES.md`'s previously-open
/// "no retry/failover logic" gap): the ceremony still completes using the
/// two genuinely reachable signers, and the resulting credential verifies
/// against the real DKG group key.
#[sqlx::test]
async fn signing_ceremony_completes_with_one_of_three_signers_unreachable(
    _pool: PgPool,
) -> sqlx::Result<()> {
    let (mut issuer, http_client, _signers) =
        common::spawn_issuer_with(common::MAX_SIGNERS, common::MIN_SIGNERS).await;
    assert_eq!(
        issuer.signers.len(),
        3,
        "test assumes a real 3-signer topology"
    );
    assert_eq!(issuer.min_signers, 2);

    // Simulate signer 1 going unreachable after DKG - real signers 2 and
    // 3 keep running (`_signers` keeps their tasks alive); only the
    // coordinator's own record of signer 1's address is redirected to a
    // port nothing on this host binds to.
    issuer.signers[0].base_url = "http://127.0.0.1:1".to_string();

    let mut claims = BTreeMap::new();
    claims.insert("role".to_string(), json!("user"));
    let device_pk = random_signing_key().verifying_key().to_bytes();

    let credential = issue_credential(&issuer, &http_client, device_pk, claims)
        .await
        .expect("ceremony must complete using the two remaining reachable signers");

    verify_credential(&issuer, &credential)
        .expect("resulting credential must verify against the real DKG group key");

    Ok(())
}

/// **Test D** - real adversarial-review finding (`docs/FINAL_ADVERSARIAL_REVIEW.md`
/// Attack 6), Phase 11's fix. `register_finish` used to write `users` and
/// `device_keys` rows *before* calling `issue_credential` (the real network
/// round trip to signer processes), with no transaction binding them
/// together - any failure in between (quorum loss, a slow/unreachable
/// signer, a network blip) left a real, permanent orphaned user row behind
/// (`idx_users_email` is unique, so the email could never cleanly
/// re-register). `routes::recovery::redeem` already got this pattern right
/// (see that function's own doc comment) - this test proves
/// `register_finish` now matches it: the FROST ceremony runs before any row
/// is persisted, so a signer-side failure leaves the database exactly as it
/// was before the call started.
#[sqlx::test]
async fn register_finish_leaves_no_orphaned_user_on_quorum_loss(pool: PgPool) -> sqlx::Result<()> {
    let (mut issuer, http_client, _signers) =
        common::spawn_issuer_with(common::MAX_SIGNERS, common::MIN_SIGNERS).await;
    assert_eq!(
        issuer.signers.len(),
        3,
        "test assumes a real 3-signer topology"
    );
    assert_eq!(issuer.min_signers, 2);

    // Break quorum: only 1 of 3 signers left reachable, below min_signers.
    // Mirrors Test C's own technique, but redirects two signers instead of
    // one - Test C proves failover *works* with one down; this test needs
    // issuance to genuinely fail, so it takes down one more than the
    // threshold tolerates.
    issuer.signers[0].base_url = "http://127.0.0.1:1".to_string();
    issuer.signers[1].base_url = "http://127.0.0.1:1".to_string();

    let state = AppState {
        policy: Default::default(),
        pool: pool.clone(),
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
    };
    let app = router(state);

    let email = "quorum-loss-orphan-regression@example.com";
    let password = b"correct horse battery staple";

    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_register_start(&mut rng, password).unwrap();
    let (status, body) = send(
        &app,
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

    let (status, _body) = send(
        &app,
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
    assert!(
        status.is_server_error() || status.is_client_error(),
        "register/finish must fail when quorum is lost, got {status}"
    );

    let user_count: i64 = sqlx::query_scalar!("SELECT count(*) FROM users WHERE email = $1", email)
        .fetch_one(&pool)
        .await?
        .unwrap_or(0);
    assert_eq!(
        user_count, 0,
        "a failed registration must leave no user row behind - the real bug this test regresses against"
    );

    let device_key_count: i64 = sqlx::query_scalar!(
        "SELECT count(*) FROM device_keys WHERE device_pk = $1",
        device_pk.as_slice(),
    )
    .fetch_one(&pool)
    .await?
    .unwrap_or(0);
    assert_eq!(
        device_key_count, 0,
        "a failed registration must leave no device_keys row behind either"
    );

    Ok(())
}

/// **Test D** - a signer that accepts the connection and then never answers.
///
/// Test C's unreachable signer refuses the connection, which fails in
/// microseconds and says nothing about a signer that hangs. This one is the
/// black hole: a listener that accepts and holds the socket open forever. With
/// the coordinator's old `reqwest::Client::new()` (no timeout) the ceremony
/// waited on it indefinitely, so every request needing a signature hung with
/// it. With `credential::signer_http_client`, the round-1 request to it times
/// out after `SIGNER_REQUEST_TIMEOUT` and the ceremony fails over to the two
/// responsive signers.
///
/// The elapsed-time floor proves the hang was really exercised (the silent
/// signer is tried first and waited out, not refused); the outer deadline is
/// what fails this test if the client is ever unbounded again.
#[sqlx::test]
async fn signing_ceremony_fails_over_a_hung_signer_within_the_request_timeout(
    _pool: PgPool,
) -> sqlx::Result<()> {
    let (mut issuer, _harness_client, _signers) =
        common::spawn_issuer_with(common::MAX_SIGNERS, common::MIN_SIGNERS).await;

    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let _black_hole = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = silent.accept().await {
            held.push(socket);
        }
    });
    issuer.signers[0].base_url = format!("http://{silent_addr}");

    let http_client = broauth_server::credential::signer_http_client().unwrap();
    let timeout = broauth_server::credential::SIGNER_REQUEST_TIMEOUT;
    let mut claims = BTreeMap::new();
    claims.insert("role".to_string(), json!("user"));
    let device_pk = random_signing_key().verifying_key().to_bytes();

    let started = std::time::Instant::now();
    let credential = tokio::time::timeout(
        timeout * 4,
        issue_credential(&issuer, &http_client, device_pk, claims),
    )
    .await
    .expect("the ceremony hung on a silent signer - the signer HTTP client is unbounded")
    .expect("the ceremony must fail over to the two responsive signers");
    let elapsed = started.elapsed();

    assert!(
        elapsed >= timeout,
        "finished in {elapsed:?}, before the {timeout:?} request timeout - the silent signer \
         was not actually waited on, so this run did not exercise a hang"
    );
    verify_credential(&issuer, &credential)
        .expect("the failed-over credential must verify against the real DKG group key");
    Ok(())
}

/// Forwards `/sign/round1` to a real signer, so it is chosen as a round-1
/// participant with a genuine commitment, then answers `/sign/round2` with a
/// 503 - a signer that dies between the rounds.
async fn spawn_round2_failing_proxy(real_base_url: String) -> String {
    use axum::extract::State;
    use axum::routing::post;

    async fn round1(
        State(real): State<Arc<String>>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> Result<axum::Json<serde_json::Value>, StatusCode> {
        let response = reqwest::Client::new()
            .post(format!("{real}/sign/round1"))
            .bearer_auth("test-signer-bearer-token")
            .json(&body)
            .send()
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        let body: serde_json::Value = response.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
        Ok(axum::Json(body))
    }
    async fn round2_fails() -> StatusCode {
        StatusCode::SERVICE_UNAVAILABLE
    }

    let app = Router::new()
        .route("/sign/round1", post(round1))
        .route("/sign/round2", post(round2_fails))
        .with_state(Arc::new(real_base_url));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// **Test E** - a signer answers round 1 and then fails round 2, while a spare
/// signer is available.
///
/// Round 1 asks signers in list order and stops at `min_signers`, so with 3
/// signers and a threshold of 2, signers 1 and 2 participate and signer 3 is
/// the spare. A round-2 failure used to abort the whole request even though a
/// full quorum of healthy signers existed - one signer dying mid-ceremony took
/// down every request in flight. The fix runs a fresh ceremony without the
/// failed signer: new ceremony id, new round-1 nonces from every participant,
/// so no nonce is ever used for two signing packages and nothing from the
/// abandoned attempt is combined with the new one.
#[sqlx::test]
async fn signing_ceremony_retries_with_a_spare_signer_when_a_participant_fails_round2(
    _pool: PgPool,
) -> sqlx::Result<()> {
    let (mut issuer, http_client, _signers) =
        common::spawn_issuer_with(common::MAX_SIGNERS, common::MIN_SIGNERS).await;
    assert_eq!(issuer.signers.len(), 3);
    assert_eq!(issuer.min_signers, 2);

    let flaky = spawn_round2_failing_proxy(issuer.signers[1].base_url.clone()).await;
    issuer.signers[1].base_url = flaky;

    let mut claims = BTreeMap::new();
    claims.insert("role".to_string(), json!("user"));
    let device_pk = random_signing_key().verifying_key().to_bytes();

    let credential = issue_credential(&issuer, &http_client, device_pk, claims)
        .await
        .expect(
            "a participant failing round 2 must not fail the request while the spare signer \
             can still complete a quorum",
        );
    verify_credential(&issuer, &credential)
        .expect("the retried ceremony's credential must verify against the real DKG group key");
    Ok(())
}
