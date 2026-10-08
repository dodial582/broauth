//! Real, database-backed integration tests for the account recovery
//! secret (docs/NEXT_PHASE_PLAN.md Phase 2) against the actual `Router`,
//! following the same real-HTTP-call, no-mocked-layer discipline every
//! other test file in this crate already uses.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{client_register_finish, client_register_start};
// Rate-limit-free: the permanent-lock test in particular drives more than
// `rate_limit::LOGIN_RATE_LIMIT` requests at the recovery endpoint on
// purpose, to prove *account*-level permanent lock, not site-wide rate
// limiting (see `tests/rate_limit_tests.rs` for that; the real,
// rate-limited `router` is used only there).
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
use broauth_token::{create_dpop_proof, create_dpop_proof_with_ath};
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

/// Runs a full, honest registration and returns `(user_id, device signing
/// key never used again - recovery always submits a fresh device_pk)`.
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

/// Logs in via OPAQUE and returns a fresh DPoP-authenticated `(session,
/// dpop_key)` - needed to reach `POST /v1/auth/recovery/register`, which
/// requires an existing authenticated session by design (see
/// `routes::recovery::register`'s doc comment).
async fn login_user(app: &Router, email: &str, password: &[u8]) -> (String, SigningKey) {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = broauth_opaque::client_login_start(&mut rng, password).unwrap();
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
        broauth_opaque::client_login_finish(&mut rng, client_state, password, &msg2).unwrap();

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

/// Registers a recovery secret for an already-authenticated user and
/// returns the plaintext secret - the one and only time it's ever visible,
/// mirroring `routes::recovery::register`'s own doc comment.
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

fn redeem_body(email: &str, recovery_secret: &str) -> Value {
    let device_pk = random_signing_key().verifying_key().to_bytes();
    json!({
        "email": email,
        "recovery_secret": recovery_secret,
        "device_pk": b64(&device_pk),
        "claims": {"role": "user"},
    })
}

#[sqlx::test]
async fn recovery_register_requires_authentication(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, _) = send(&app, "POST", "/v1/auth/recovery/register", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[sqlx::test]
async fn recovery_redeem_succeeds_and_revokes_existing_sessions(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "recover-me@example.com";
    let password = b"correct horse battery staple";

    register_user(&app, email, password).await;
    let (session_id, dpop_key) = login_user(&app, email, password).await;
    let recovery_secret = register_recovery_secret(&app, &session_id, &dpop_key).await;

    // The pre-recovery session is genuinely active before redemption.
    let me_proof =
        create_dpop_proof_with_ath(&dpop_key, "GET", "https://broauth.test/v1/me", &session_id);
    let (status, _) = send_bearer(
        &app,
        "GET",
        "/v1/me",
        None,
        Some(&me_proof),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/recovery/redeem",
        Some(redeem_body(email, &recovery_secret)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "recovery/redeem: {body:?}");
    assert!(body["credential"]["issuer_signature"].is_array());
    assert!(
        !body["credential"]["issuer_signature"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Recovery revokes every pre-existing session - the old DPoP key's
    // session no longer authenticates anything, even with a fresh proof
    // presenting the same (now-revoked) token.
    let me_proof_again =
        create_dpop_proof_with_ath(&dpop_key, "GET", "https://broauth.test/v1/me", &session_id);
    let (status, _) = send_bearer(
        &app,
        "GET",
        "/v1/me",
        None,
        Some(&me_proof_again),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Single-use: the secret that just recovered the account is gone.
    // Replaying it is answered exactly like any wrong or unregistered secret.
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/recovery/redeem",
        Some(redeem_body(email, &recovery_secret)),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a redeemed secret must not redeem again: {body:?}"
    );
    assert_eq!(body["error_code"], "recovery_invalid");
    Ok(())
}

/// RL-003/RL-005 regression test (docs/RATE_LIMITING_DECISIONS.md §4,
/// docs/RATE_LIMITING_SECURITY_MODEL.md §5/§6) - supersedes this test's
/// own prior assertion, which encoded the most severe finding in the
/// whole rate-limiting review: even the *true* recovery secret was
/// unconditionally, permanently rejected once an unrelated party's 5
/// wrong guesses tripped the lock, with no self-service path back. The
/// lock is now time-boxed (`locked_until`, mirroring login's own
/// pattern) and, more importantly, the secret is verified *before* any
/// lock-state check - a correct match always succeeds regardless of
/// prior lock state.
#[sqlx::test]
async fn recovery_redeem_locks_temporarily_but_the_true_secret_always_succeeds(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "gets-locked@example.com";
    let password = b"correct horse battery staple";

    register_user(&app, email, password).await;
    let (session_id, dpop_key) = login_user(&app, email, password).await;
    let real_secret = register_recovery_secret(&app, &session_id, &dpop_key).await;

    // MAX_RECOVERY_ATTEMPTS is 5 (repository::recovery_secrets). The first
    // 4 wrong attempts are ordinary, indistinguishable failures; the 5th
    // is the one that crosses the threshold and must report the
    // distinguishable, but now time-boxed, lock instead.
    for attempt in 1..=4 {
        let (status, body) = send(
            &app,
            "POST",
            "/v1/auth/recovery/redeem",
            Some(redeem_body(email, "definitely-the-wrong-secret")),
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {body:?}"
        );
        assert_eq!(body["error_code"], "recovery_invalid", "attempt {attempt}");
    }

    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/recovery/redeem",
        Some(redeem_body(email, "definitely-the-wrong-secret")),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "5th attempt: {body:?}");
    assert_eq!(body["error_code"], "recovery_locked");

    // A further wrong guess while still locked must still fail, not
    // silently succeed - the fix changes what happens on a *correct*
    // secret only.
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/recovery/redeem",
        Some(redeem_body(email, "still-the-wrong-secret")),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "wrong guess while locked: {body:?}"
    );
    assert_eq!(body["error_code"], "recovery_locked");

    // The true secret holder must succeed even while the lock is still
    // active - this is the actual fix: RL-003 found that an unrelated
    // party needed only 5 unauthenticated requests to permanently strip
    // the real owner's only recovery path.
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/recovery/redeem",
        Some(redeem_body(email, &real_secret)),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the true secret holder must succeed even while the account is \
         in its automatic-lock window - this is exactly the RL-003 \
         denial-of-service if it fails: {body:?}"
    );
    assert!(body["credential"].is_object());
    Ok(())
}

#[sqlx::test]
async fn recovery_redeem_indistinguishable_for_every_non_success_case(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "has-no-recovery-secret@example.com";
    let password = b"correct horse battery staple";
    register_user(&app, email, password).await;

    // Case 1: no account exists at all for this email.
    let (status_a, body_a) = send(
        &app,
        "POST",
        "/v1/auth/recovery/redeem",
        Some(redeem_body("nobody-here@example.com", "whatever")),
        None,
    )
    .await;

    // Case 2: the account exists but never registered a recovery secret.
    let (status_b, body_b) = send(
        &app,
        "POST",
        "/v1/auth/recovery/redeem",
        Some(redeem_body(email, "whatever")),
        None,
    )
    .await;

    assert_eq!(status_a, StatusCode::UNAUTHORIZED);
    assert_eq!(status_a, status_b);
    assert_eq!(body_a["error_code"], "recovery_invalid");
    assert_eq!(body_a["error_code"], body_b["error_code"]);
    assert_eq!(body_a["message"], body_b["message"]);
    Ok(())
}

/// One recovery secret, two concurrent redeems: exactly one credential.
///
/// The interleaving is forced, not hoped for, and nothing in production
/// code bends to make it happen. This test holds a row lock on the secret
/// while both requests are in flight. `redeem` verifies the secret against
/// an unlocked read, so both requests pass verification and then queue on
/// that lock at their first write to the row. Two backends waiting on a
/// lock is the proof that both are past the check before either can
/// consume; only then is the lock released.
///
/// Without the atomic, hash-conditioned DELETE in `redeem`, both requests
/// go on to return 201 - the time-of-check/time-of-use bug this pins.
#[sqlx::test]
async fn concurrent_redeems_of_one_secret_yield_exactly_one_credential(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool.clone()).await;
    let app = router(state);
    let email = "recovery-race@example.com";
    let password = b"correct horse battery staple";

    let user_id: uuid::Uuid = register_user(&app, email, password).await.parse().unwrap();
    let (session_id, dpop_key) = login_user(&app, email, password).await;
    let secret = register_recovery_secret(&app, &session_id, &dpop_key).await;

    let mut row_lock = pool.begin().await?;
    sqlx::query("SELECT 1 FROM recovery_secrets WHERE user_id = $1 FOR UPDATE")
        .bind(user_id)
        .execute(&mut *row_lock)
        .await?;

    let spawn_redeem = |app: Router| {
        let body = redeem_body(email, &secret);
        tokio::spawn(async move {
            send(&app, "POST", "/v1/auth/recovery/redeem", Some(body), None).await
        })
    };
    let first = spawn_redeem(app.clone());
    let second = spawn_redeem(app.clone());

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&pool)
        .await?;
        if waiting >= 2 || (first.is_finished() && second.is_finished()) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "both redeems never reached the held row lock (waiting={waiting})"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    row_lock.commit().await?;

    let (status_1, body_1) = first.await.unwrap();
    let (status_2, body_2) = second.await.unwrap();
    let created = [status_1, status_2]
        .iter()
        .filter(|s| **s == StatusCode::CREATED)
        .count();
    assert_eq!(
        created, 1,
        "one secret must mint exactly one credential: {status_1} {body_1:?} / {status_2} {body_2:?}"
    );
    let (loser_status, loser_body) = if status_1 == StatusCode::CREATED {
        (status_2, body_2)
    } else {
        (status_1, body_1)
    };
    assert_eq!(loser_status, StatusCode::UNAUTHORIZED, "{loser_body:?}");
    assert_eq!(loser_body["error_code"], "recovery_invalid");

    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM recovery_secrets WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(remaining, 0, "the winning redeem must consume the secret");

    // Registration issued one credential and recovery exactly one more: the
    // losing request left nothing behind.
    let credentials: i64 =
        sqlx::query_scalar("SELECT count(*) FROM credentials WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(
        credentials, 2,
        "the losing redeem must not persist a credential"
    );
    Ok(())
}

/// A wrong guess that races the lock must be answered `recovery_locked`, never
/// a 500.
///
/// `redeem` reads the secret without a lock, checks `locked_until`, and only
/// then records the failed attempt with a conditional
/// `UPDATE ... WHERE locked_until IS NULL OR locked_until <= now()`. If another
/// request locks the row in between, that UPDATE matches nothing.
///
/// Forced, not hoped for: this test writes the lock in a transaction it holds
/// open. The wrong guess reads the last committed row - still unlocked -
/// passes the lock check, and queues on the row at its UPDATE. Only once
/// Postgres shows it waiting does the test commit the lock, so the UPDATE
/// re-evaluates against a locked row.
#[sqlx::test]
async fn a_wrong_guess_that_races_a_lock_is_answered_locked_not_500(
    pool: PgPool,
) -> sqlx::Result<()> {
    const EMAIL: &str = "lock-race@example.com";
    let (state, _secrets) = test_state(pool.clone()).await;
    let app = router(state);
    let password = b"correct horse battery staple";

    let user_id: uuid::Uuid = register_user(&app, EMAIL, password).await.parse().unwrap();
    let (session_id, dpop_key) = login_user(&app, EMAIL, password).await;
    register_recovery_secret(&app, &session_id, &dpop_key).await;

    let mut concurrent_lock = pool.begin().await?;
    sqlx::query(
        "UPDATE recovery_secrets \
         SET failed_attempts = 5, locked_until = now() + interval '15 minutes' \
         WHERE user_id = $1",
    )
    .bind(user_id)
    .execute(&mut *concurrent_lock)
    .await?;

    let guess = {
        let app = app.clone();
        tokio::spawn(async move {
            send(
                &app,
                "POST",
                "/v1/auth/recovery/redeem",
                Some(redeem_body(EMAIL, "definitely-the-wrong-secret")),
                None,
            )
            .await
        })
    };

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&pool)
        .await?;
        if waiting >= 1 || guess.is_finished() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the wrong guess never queued on the locked row"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    concurrent_lock.commit().await?;

    let (status, body) = guess.await.unwrap();
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a wrong guess that lost the race to a lock must be answered as locked: {body:?}"
    );
    assert_eq!(body["error_code"], "recovery_locked");
    Ok(())
}

#[sqlx::test]
async fn revocation_closure_recovery_ends_browser_grants(pool: PgPool) {
    let (state, _guard) = test_state(pool.clone()).await;
    let app = router(state);
    let email = "browser-recovery@example.test";
    let id: uuid::Uuid = register_user(&app, email, b"recovery test password")
        .await
        .parse()
        .unwrap();
    let (session, key) = login_user(&app, email, b"recovery test password").await;
    broauth_server::repository::BrowserSessionRepository::new(&pool)
        .create(id, chrono::Utc::now() + chrono::Duration::minutes(10))
        .await
        .unwrap();
    let secret = register_recovery_secret(&app, &session, &key).await;
    assert_eq!(
        send(
            &app,
            "POST",
            "/v1/auth/recovery/redeem",
            Some(redeem_body(email, &secret)),
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM browser_sessions WHERE user_id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
}
