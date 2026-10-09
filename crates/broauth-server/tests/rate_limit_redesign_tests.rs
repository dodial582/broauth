//! Real, database-backed integration tests for the rate-limiting redesign
//! (docs/RATE_LIMITING_SECURITY_MODEL.md, docs/RATE_LIMITING_DECISIONS.md,
//! both revision 2) - against the real, rate-limited
//! `broauth_server::routes::router`, real Postgres, and real OPAQUE
//! client flows throughout, per this task's own instruction that the
//! falsification simulations in `tools/rate_limit_falsification/` are
//! design evidence only, not proof the production code is correct.
//! Every test states which invariant it targets.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{
    client_login_finish, client_login_start, client_register_finish, client_register_start,
};
use broauth_server::routes::router;
use broauth_server::state::AppState;
use broauth_token::{create_dpop_proof, create_dpop_proof_with_ath};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use rand_core::RngCore;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

/// Deliberately small service-protection values, pinned to what this
/// module's assertions were originally written against. The production
/// defaults (`RateLimitConfig::default()`, sized for 100k users in
/// `rate_limit.rs`) refill far faster than a single sequential caller can
/// consume, so a shed-load test running against them could never drain a
/// bucket and would assert nothing. The *mechanism* under test - continuous
/// refill, per-resource-class isolation, fail-closed behavior - is
/// value-independent, which is exactly why these are configuration.
const TEST_RATE_LIMITS: broauth_server::rate_limit::RateLimitConfig =
    broauth_server::rate_limit::RateLimitConfig {
        service_cheap_capacity: 250.0,
        service_cheap_refill_per_second: 250.0 / 60.0,
        service_expensive_capacity: 20.0,
        service_expensive_refill_per_second: 20.0 / 60.0,
        client_rate_limit: 100,
    };

mod common;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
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
            rate_limits: TEST_RATE_LIMITS,
        },
        signers,
    )
}

const DEFAULT_TEST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

async fn send_from(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    dpop: Option<&str>,
    ip: IpAddr,
) -> (StatusCode, Value) {
    send_from_bearer(app, method, path, body, dpop, None, ip).await
}

/// Same as `send_from`, plus an `Authorization: DPoP <token>` header when
/// `bearer` is `Some` - required by `AuthenticatedSession` since the
/// `ath`-binding fix (docs/DESIGN_DELTA.md).
#[allow(clippy::too_many_arguments)]
async fn send_from_bearer(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    dpop: Option<&str>,
    bearer: Option<&str>,
    ip: IpAddr,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(proof) = dpop {
        builder = builder.header("DPoP", proof);
    }
    if let Some(token) = bearer {
        builder = builder.header("Authorization", format!("DPoP {token}"));
    }
    let mut request = match body {
        Some(json_body) => builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&json_body).unwrap()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    request
        .extensions_mut()
        .insert(MockConnectInfo(SocketAddr::new(ip, 0)));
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

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    dpop: Option<&str>,
) -> (StatusCode, Value) {
    send_from(app, method, path, body, dpop, DEFAULT_TEST_IP).await
}

/// `/v1/oidc/token` requires `application/x-www-form-urlencoded`
/// (RFC 6749 §4.1.3, `token.rs`'s own doc comment) - `send`/`send_from`
/// above always send JSON, which the `Form<TokenRequest>` extractor
/// rejects with a non-JSON body before this crate's own error mapping
/// ever runs. Mirrors `oidc_tests.rs`'s own `send_form` helper, IP-aware.
async fn send_form_from(
    app: &Router,
    path: &str,
    form: &[(&str, &str)],
    ip: IpAddr,
) -> (StatusCode, Value) {
    let body = form
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencoding_lite(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    request
        .extensions_mut()
        .insert(MockConnectInfo(SocketAddr::new(ip, 0)));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json_body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json_body)
}

/// Minimal percent-encoding sufficient for this file's fixed set of
/// test-controlled values - not a general-purpose encoder, same scope
/// `oidc_tests.rs`'s own copy states.
fn urlencoding_lite(s: &str) -> String {
    let mut out = String::new();
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

async fn register_user_from(app: &Router, email: &str, password: &[u8], ip: IpAddr) -> String {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_register_start(&mut rng, password).unwrap();
    let (status, body) = send_from(
        app,
        "POST",
        "/v1/auth/register/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
        ip,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "register/start: {body:?}");
    let registration_id = body["registration_id"].as_str().unwrap().to_string();
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());

    let (msg3, _export_key) =
        client_register_finish(&mut rng, client_state, password, &msg2).unwrap();
    let device_pk = random_signing_key().verifying_key().to_bytes();

    let (status, body) = send_from(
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
        ip,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register/finish: {body:?}");
    body["user_id"].as_str().unwrap().to_string()
}

/// One genuine, honest login to completion, returning just the raw
/// `opaque_message3` bytes - replayed as a "foreign" message3 against
/// fresh login attempts to drive the server's real "credential didn't
/// validate" path, the same technique `tests/api_tests.rs`'s own module
/// doc comment explains is the only honest way to reach it (an honest
/// client's `client_login_finish` fails locally, before message3 exists,
/// for a genuinely wrong password - it can never produce one to send).
async fn donor_message3(app: &Router, email: &str, password: &[u8], ip: IpAddr) -> Vec<u8> {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_login_start(&mut rng, password).unwrap();
    let (_, body) = send_from(
        app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
        ip,
    )
    .await;
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());
    let (msg3, ..) = client_login_finish(&mut rng, client_state, password, &msg2).unwrap();
    msg3
}

async fn finish_with_message3_from(
    app: &Router,
    email: &str,
    message3: &[u8],
    ip: IpAddr,
) -> (StatusCode, Value) {
    let mut rng = rand::rngs::OsRng;
    let (msg1, _client_state) =
        client_login_start(&mut rng, b"unused - only opaque_message1 shape matters").unwrap();
    let (_, body) = send_from(
        app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
        ip,
    )
    .await;
    let login_id = body["login_id"].as_str().unwrap().to_string();

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    send_from(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(message3) })),
        Some(&proof),
        ip,
    )
    .await
}

async fn login_finish_only_from(
    app: &Router,
    email: &str,
    password: &[u8],
    ip: IpAddr,
) -> (StatusCode, Value) {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_login_start(&mut rng, password).unwrap();
    let (_, body) = send_from(
        app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
        ip,
    )
    .await;
    let login_id = body["login_id"].as_str().unwrap().to_string();
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());
    let (msg3, ..) = client_login_finish(&mut rng, client_state, password, &msg2).unwrap();

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    send_from(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(&msg3) })),
        Some(&proof),
        ip,
    )
    .await
}

// ---------------------------------------------------------------------
// RL-003: genuine concurrent attacker/victim races, against the real,
// rate-limited router.
// ---------------------------------------------------------------------

/// The core RL-003 regression test, run with real concurrency: the
/// attacker's 5 failing attempts and the victim's one correct attempt
/// are fired via `tokio::spawn` so the async runtime can genuinely
/// interleave them (not sequential `.await`s that merely appear
/// concurrent in source order) - per this task's own explicit
/// requirement for "genuine concurrent attacker/victim requests." Real
/// OPAQUE throughout, real Postgres, the real rate-limited router.
/// Attacker and victim use distinct IPs so the per-client dimension
/// cannot confound what's being tested (the account dimension).
#[sqlx::test]
async fn concurrent_attacker_failures_never_block_the_real_owners_simultaneous_correct_login(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "concurrent-victim@example.com";
    let password = b"the real owner's actual password";
    // `finish_with_message3_from`/`donor_message3` each make their own
    // `login/start` call internally - reusing one IP for all 5 attacker
    // attempts plus the donor fetch would hit `LOGIN_RATE_LIMIT` (5) on
    // that dimension before ever reaching the account-level assertion
    // this test targets. A distinct IP per attempt (a realistic shape for
    // a real distributed attacker anyway) keeps the per-IP dimension out
    // of the way of what's being tested.
    let donor_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    let attacker_ips: [IpAddr; 5] = [
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 13)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 14)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 15)),
    ];
    let victim_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

    register_user_from(&app, email, password, donor_ip).await;
    let donor = donor_message3(&app, email, password, donor_ip).await;

    let mut attacker_handles = Vec::new();
    for attacker_ip in attacker_ips {
        let app = app.clone();
        let email = email.to_string();
        let donor = donor.clone();
        attacker_handles.push(tokio::spawn(async move {
            finish_with_message3_from(&app, &email, &donor, attacker_ip).await
        }));
    }
    let victim_handle = {
        let app = app.clone();
        let email = email.to_string();
        let password = password.to_vec();
        tokio::spawn(
            async move { login_finish_only_from(&app, &email, &password, victim_ip).await },
        )
    };

    for h in attacker_handles {
        let (status, _) = h.await.unwrap();
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (victim_status, victim_body) = victim_handle.await.unwrap();
    assert_eq!(
        victim_status,
        StatusCode::OK,
        "the real owner's genuinely concurrent, correct login must succeed \
         regardless of how it interleaved with the attacker's 5 failing \
         attempts against the same account - this is exactly the RL-003 \
         denial-of-service if it fails: {victim_body:?}"
    );
    assert!(victim_body["session_id"].is_string());
    Ok(())
}

/// The same race, repeated with the victim's correct attempt fired
/// *after* all 5 attacker failures have already completed and the
/// account is confirmed locked - the deterministic complement to the
/// concurrent version above (catches ordering-logic bugs the race alone
/// might not reliably hit every run).
#[sqlx::test]
async fn owners_correct_login_succeeds_immediately_after_the_account_is_already_locked(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "sequential-victim@example.com";
    let password = b"another real password";
    let donor_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 29));
    let attacker_ips: [IpAddr; 5] = [
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 31)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 32)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 33)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 34)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 35)),
    ];
    let victim_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 40));

    register_user_from(&app, email, password, donor_ip).await;
    let donor = donor_message3(&app, email, password, donor_ip).await;

    for attacker_ip in attacker_ips {
        let (status, _) = finish_with_message3_from(&app, email, &donor, attacker_ip).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    let (status, body) = login_finish_only_from(&app, email, password, victim_ip).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the real owner's correct login must succeed immediately, even \
         right after the account was driven into its locked window: {body:?}"
    );
    Ok(())
}

/// Real, honest login returning the session-bound DPoP signing key, for
/// tests that need to call authenticated endpoints afterward
/// (`recovery/register`) - mirrors `recovery_tests.rs`'s own
/// `login_user` helper exactly, adapted for this file's IP-aware `send`.
async fn login_user_from_real(
    app: &Router,
    email: &str,
    password: &[u8],
    ip: IpAddr,
) -> (String, SigningKey) {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_login_start(&mut rng, password).unwrap();
    let (status, body) = send_from(
        app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
        ip,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login/start: {body:?}");
    let login_id = body["login_id"].as_str().unwrap().to_string();
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());
    let (msg3, ..) = client_login_finish(&mut rng, client_state, password, &msg2).unwrap();

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    let (status, body) = send_from(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(&msg3) })),
        Some(&proof),
        ip,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login/finish: {body:?}");
    let session_id = body["session_id"].as_str().unwrap().to_string();
    (session_id, dpop_key)
}

async fn register_recovery_secret_from(
    app: &Router,
    session_id: &str,
    dpop_key: &SigningKey,
    ip: IpAddr,
) -> String {
    let proof = create_dpop_proof_with_ath(
        dpop_key,
        "POST",
        "https://broauth.test/v1/auth/recovery/register",
        session_id,
    );
    let (status, body) = send_from_bearer(
        app,
        "POST",
        "/v1/auth/recovery/register",
        None,
        Some(&proof),
        Some(session_id),
        ip,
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

/// The recovery-side counterpart to the login race above - real
/// concurrency, real recovery secret, against `recovery/redeem` (the
/// "expensive" tier). Attacker and victim on distinct IPs.
#[sqlx::test]
async fn concurrent_recovery_guesses_never_block_the_true_secret_holders_simultaneous_redemption(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "concurrent-recovery-victim@example.com";
    let password = b"recovery race password";
    let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
    let victim_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 60));

    register_user_from(&app, email, password, attacker_ip).await;
    let (session_id, dpop_key) = login_user_from_real(&app, email, password, attacker_ip).await;
    let real_secret =
        register_recovery_secret_from(&app, &session_id, &dpop_key, attacker_ip).await;

    let mut attacker_handles = Vec::new();
    for _ in 0..5 {
        let app = app.clone();
        let email = email.to_string();
        attacker_handles.push(tokio::spawn(async move {
            send_from(
                &app,
                "POST",
                "/v1/auth/recovery/redeem",
                Some(redeem_body(&email, "definitely-the-wrong-secret")),
                None,
                attacker_ip,
            )
            .await
        }));
    }
    let victim_handle = {
        let app = app.clone();
        let email = email.to_string();
        let real_secret = real_secret.clone();
        tokio::spawn(async move {
            send_from(
                &app,
                "POST",
                "/v1/auth/recovery/redeem",
                Some(redeem_body(&email, &real_secret)),
                None,
                victim_ip,
            )
            .await
        })
    };

    // Exactly one of these 5 concurrent wrong guesses is, non-deterministically,
    // the one that crosses `MAX_RECOVERY_ATTEMPTS` and correctly reports
    // the lock itself (`403 recovery_locked`) rather than a plain wrong
    // guess (`401 recovery_invalid`) - the same real behavior
    // `recovery_tests.rs::recovery_redeem_locks_temporarily_but_the_true_secret_always_succeeds`
    // already asserts for the *sequential* 5th attempt specifically.
    // Under genuine concurrency, *which* of the 5 races to be that one is
    // real nondeterminism, not a bug - confirmed by this test failing on
    // a rerun with a hardcoded "always 401" assertion before this fix,
    // which was the test being wrong, not the implementation: what must
    // never happen is any attacker request succeeding.
    for h in attacker_handles {
        let (status, _) = h.await.unwrap();
        assert!(
            status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
            "each concurrent wrong guess must be rejected as either a plain \
             wrong guess or the lock it just triggered, never anything else \
             (got {status})"
        );
    }
    let (victim_status, victim_body) = victim_handle.await.unwrap();
    assert_eq!(
        victim_status,
        StatusCode::CREATED,
        "the true secret holder's genuinely concurrent redemption must \
         succeed regardless of how it interleaved with 5 concurrent wrong \
         guesses against the same account: {victim_body:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------
// RL-008: limiter-store failure, against the real Postgres pool.
// ---------------------------------------------------------------------

/// Severs the real connection pool mid-test and confirms the rate-limited
/// router fails *closed* (a clean `500`, never a silently-admitted
/// request) - the actual database-level test this codebase's own
/// `ServerError::Database -> 500, never next.run()` mapping had, until
/// now, only code-reading evidence for.
#[sqlx::test]
async fn limiter_store_failure_fails_closed_not_open(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    // A closed pool: every subsequent query against it returns
    // `sqlx::Error::PoolClosed` (or similar) immediately - the real
    // failure mode this test targets, not a simulation of one.
    state.pool.close().await;
    let app = router(state);

    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": "nobody@example.com", "opaque_message1": "AA==" })),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "a severed limiter store must fail the request closed (500), \
         never silently bypass rate limiting and reach the handler: {body:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------
// Alternate-endpoint / tier-bypass checks.
// ---------------------------------------------------------------------

/// Confirms the router-group move made by this redesign
/// (`routes::mod::expensive_routes`) actually took effect at the HTTP
/// level: `register/finish` must be bounded by the tight
/// `EXPENSIVE_RATE_LIMIT` (5/60s), not the far looser `DEFAULT_RATE_LIMIT`
/// (100/60s) or left accidentally unbounded by the move.
#[sqlx::test]
async fn register_finish_is_bounded_by_the_expensive_tier_not_a_looser_one(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let pool = state.pool.clone();
    let app = router(state);
    // Spend the budget inside ONE fixed window (DESIGN_DELTA #176).
    common::wait_for_room_in_the_current_window(
        &pool,
        broauth_server::rate_limit::EXPENSIVE_RATE_WINDOW_SECONDS,
        20.0,
    )
    .await;
    let window_at_start = common::current_window(
        &pool,
        broauth_server::rate_limit::EXPENSIVE_RATE_WINDOW_SECONDS,
    )
    .await;

    for attempt in 1..=5 {
        let (status, body) = send(
            &app,
            "POST",
            "/v1/auth/register/finish",
            Some(json!({
                "registration_id": uuid::Uuid::new_v4().to_string(),
                "opaque_message3": "AA==",
                "device_pk": "AA==",
                "claims": {},
            })),
            None,
        )
        .await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "attempt {attempt} of 5 must not be rate limited yet: {body:?}"
        );
    }
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/register/finish",
        Some(json!({
            "registration_id": uuid::Uuid::new_v4().to_string(),
            "opaque_message3": "AA==",
            "device_pk": "AA==",
            "claims": {},
        })),
        None,
    )
    .await;
    assert_eq!(
        common::current_window(
            &pool,
            broauth_server::rate_limit::EXPENSIVE_RATE_WINDOW_SECONDS
        )
        .await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "register/finish must be bounded by the tight expensive-tier \
         per-client limit, not silently left under a looser one after \
         being moved into its own route group: {body:?}"
    );
    Ok(())
}

/// TOTP `enroll`/`confirm` require an existing `AuthenticatedSession` -
/// confirms they cannot serve as an unauthenticated bypass around
/// anything the login tier protects (an attacker without a valid session
/// can never reach them at all, regardless of rate-limit state).
#[sqlx::test]
async fn totp_routes_are_unreachable_without_an_authenticated_session(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, _) = send(&app, "POST", "/v1/auth/totp/enroll", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(
        &app,
        "POST",
        "/v1/auth/totp/confirm",
        Some(json!({ "totp_code": "000000" })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

// ---------------------------------------------------------------------
// RL-001: per-`client_id`, cheap-vs-expensive resource class, and
// trusted-proxy isolation, against the real router.
// ---------------------------------------------------------------------

/// `/v1/oidc/token`'s per-`client_id` budget (RL-001,
/// docs/RATE_LIMITING_DECISIONS.md §3) is checked before the client even
/// needs to exist, so this is reachable with garbage `code`/`redirect_uri`/
/// `code_verifier` values - only `grant_type` needs to be well-formed to
/// pass the check ahead of it.
#[sqlx::test]
async fn token_endpoint_per_client_id_budget_is_disjoint_from_a_different_client(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let pool = state.pool.clone();
    let app = router(state);
    // Spend the budget inside ONE fixed window (DESIGN_DELTA #176).
    common::wait_for_room_in_the_current_window(
        &pool,
        broauth_server::rate_limit::CLIENT_RATE_WINDOW_SECONDS,
        20.0,
    )
    .await;
    let window_at_start = common::current_window(
        &pool,
        broauth_server::rate_limit::CLIENT_RATE_WINDOW_SECONDS,
    )
    .await;

    let token_form = |client_id: &'static str| {
        vec![
            ("grant_type", "authorization_code"),
            ("code", "garbage"),
            ("redirect_uri", "https://example.com/cb"),
            ("client_id", client_id),
            ("code_verifier", "garbage"),
        ]
    };

    // `DEFAULT_RATE_LIMIT` (per-IP) and `CLIENT_RATE_LIMIT` (per-client_id)
    // are both 100 - a single fixed IP for all of client-a's 101 requests
    // would also exhaust the per-IP dimension, leaving it ambiguous which
    // dimension actually produced the rejection. A distinct IP per
    // request (the same "distributed, individually-compliant" shape used
    // elsewhere in this file) keeps the per-IP dimension out of the way
    // entirely, so only the per-client_id dimension can be what rejects
    // client-a here - this is the real, specific property this test
    // targets, not just "some 429 happened."
    let client_a_ip = |i: u32| {
        IpAddr::V4(Ipv4Addr::new(
            10,
            100 + ((i / 65536) % 100) as u8,
            ((i / 256) % 256) as u8,
            (i % 256) as u8,
        ))
    };
    let client_b_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 201));

    for attempt in 1..=100u32 {
        let (status, body) = send_form_from(
            &app,
            "/v1/oidc/token",
            &token_form("client-a"),
            client_a_ip(attempt),
        )
        .await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "client-a attempt {attempt} of 100 must not be rate limited yet: {body:?}"
        );
    }
    let (status, body) = send_form_from(
        &app,
        "/v1/oidc/token",
        &token_form("client-a"),
        client_a_ip(101),
    )
    .await;
    assert_eq!(
        common::current_window(
            &pool,
            broauth_server::rate_limit::CLIENT_RATE_WINDOW_SECONDS
        )
        .await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "client-a's own per-client_id budget must now bind, even though \
         every request came from a distinct IP (the per-IP dimension \
         never bound for any single one of them): {body:?}"
    );
    assert_eq!(body["error"], "rate_limited");

    // A different client_id, from yet another fresh IP - must not share
    // client-a's exhausted per-client_id budget.
    let (status, body) =
        send_form_from(&app, "/v1/oidc/token", &token_form("client-b"), client_b_ip).await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "client-b must have its own independent per-client_id budget: {body:?}"
    );
    Ok(())
}

/// The same disjointness property for `/v1/oidc/authorize`.
#[sqlx::test]
async fn authorize_endpoint_per_client_id_budget_is_disjoint_from_a_different_client(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let pool = state.pool.clone();
    let app = router(state);
    // Spend the budget inside ONE fixed window (DESIGN_DELTA #176).
    common::wait_for_room_in_the_current_window(
        &pool,
        broauth_server::rate_limit::CLIENT_RATE_WINDOW_SECONDS,
        20.0,
    )
    .await;
    let window_at_start = common::current_window(
        &pool,
        broauth_server::rate_limit::CLIENT_RATE_WINDOW_SECONDS,
    )
    .await;

    let authorize_path = |client_id: &str| {
        format!(
            "/v1/oidc/authorize?response_type=code&client_id={client_id}&redirect_uri=https://example.com/cb&scope=openid&code_challenge=abc&code_challenge_method=S256"
        )
    };

    // Same reasoning as the token endpoint test above: a distinct IP per
    // client-x request isolates this test to the per-client_id dimension
    // specifically, rather than leaving it ambiguous whether the per-IP
    // dimension is what actually rejected client-x.
    let client_x_ip = |i: u32| {
        IpAddr::V4(Ipv4Addr::new(
            10,
            150 + ((i / 65536) % 100) as u8,
            ((i / 256) % 256) as u8,
            (i % 256) as u8,
        ))
    };
    let client_y_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 211));

    for attempt in 1..=100u32 {
        let (status, body) = send_from(
            &app,
            "GET",
            &authorize_path("client-x"),
            None,
            None,
            client_x_ip(attempt),
        )
        .await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "client-x attempt {attempt} of 100 must not be rate limited yet: {body:?}"
        );
    }
    let (status, body) = send_from(
        &app,
        "GET",
        &authorize_path("client-x"),
        None,
        None,
        client_x_ip(101),
    )
    .await;
    assert_eq!(
        common::current_window(
            &pool,
            broauth_server::rate_limit::CLIENT_RATE_WINDOW_SECONDS
        )
        .await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "client-x's own per-client_id budget must now bind, even though \
         every request came from a distinct IP: {body:?}"
    );

    let (status, body) = send_from(
        &app,
        "GET",
        &authorize_path("client-y"),
        None,
        None,
        client_y_ip,
    )
    .await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "client-y must have its own independent per-client_id budget: {body:?}"
    );
    Ok(())
}

/// RL-004: exhausting the "expensive" service-protection resource class
/// via `register/finish` must not affect the "cheap" class's admission of
/// `login/start` - real HTTP, real Postgres, complementing the model-level
/// evidence in `docs/RATE_LIMITING_FALSIFICATION_RESULTS.md`.
#[sqlx::test]
async fn expensive_resource_class_exhaustion_does_not_affect_the_cheap_class(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let overshoot = (TEST_RATE_LIMITS.service_expensive_capacity as u32) * 2;
    for i in 0..overshoot {
        let ip = IpAddr::V4(Ipv4Addr::new(
            10,
            ((i / 65536) % 256) as u8,
            ((i / 256) % 256) as u8,
            (i % 256) as u8,
        ));
        send_from(
            &app,
            "POST",
            "/v1/auth/register/finish",
            Some(json!({
                "registration_id": uuid::Uuid::new_v4().to_string(),
                "opaque_message3": "AA==",
                "device_pk": "AA==",
                "claims": {},
            })),
            None,
            ip,
        )
        .await;
    }

    let fresh_ip = IpAddr::V4(Ipv4Addr::new(10, 250, 250, 251));
    let (status, body) = send_from(
        &app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": "unaffected@example.com", "opaque_message1": "AA==" })),
        None,
        fresh_ip,
    )
    .await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the cheap resource class must be unaffected by the expensive \
         class's exhaustion - they are independent buckets: {body:?}"
    );
    Ok(())
}

/// RL-006 (trusted-proxy handling), exercised through the *full* real
/// middleware stack this time, not just the unit-level
/// `resolve_client_ip` function: two distinct forwarded clients behind
/// the same configured trusted proxy peer must get two independent
/// per-client buckets.
#[sqlx::test]
async fn trusted_proxy_forwarded_clients_get_independent_buckets_through_the_real_stack(
    pool: PgPool,
) -> sqlx::Result<()> {
    let proxy_peer = IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1));
    let (issuer, http_client, _signers) = common::spawn_test_issuer().await;
    let state = AppState {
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
        trusted_proxy_ips: Arc::new(vec![proxy_peer.into()]),
        trusted_proxy_hops: 1,
        cors_allowed_origins: Arc::new(Vec::new()),
        rate_limits: TEST_RATE_LIMITS,
    };
    let pool = state.pool.clone();
    let app = router(state);
    // Spend the budget inside ONE fixed window (DESIGN_DELTA #176).
    common::wait_for_room_in_the_current_window(
        &pool,
        broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS,
        20.0,
    )
    .await;
    let window_at_start =
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await;

    let send_via_proxy = |app: &Router, forwarded_for: &'static str| {
        let app = app.clone();
        async move {
            let mut request = Request::builder()
                .method("POST")
                .uri("/v1/auth/login/start")
                .header("content-type", "application/json")
                .header("x-forwarded-for", forwarded_for)
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({ "email": "nobody@example.com", "opaque_message1": "AA==" }),
                    )
                    .unwrap(),
                ))
                .unwrap();
            request
                .extensions_mut()
                .insert(MockConnectInfo(SocketAddr::new(proxy_peer, 0)));
            let response = app.oneshot(request).await.unwrap();
            response.status()
        }
    };

    for attempt in 1..=5 {
        let status = send_via_proxy(&app, "203.0.113.101").await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "forwarded client A attempt {attempt}"
        );
    }
    let status = send_via_proxy(&app, "203.0.113.101").await;
    assert_eq!(
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "forwarded client A's own budget must now bind"
    );

    // A different forwarded client, through the *same literal proxy peer
    // address* - must not share client A's exhausted bucket.
    let status = send_via_proxy(&app, "203.0.113.102").await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "a different X-Forwarded-For client behind the same trusted proxy \
         peer must have its own independent bucket"
    );
    Ok(())
}

/// The same property through the full middleware stack, against a proxy
/// that appends what it observed to client-supplied `X-Forwarded-For`
/// (nginx's `$proxy_add_x_forwarded_for`, most cloud load balancers). Two
/// different real clients both send the same forged prefix. If the forged
/// value chose the bucket, client B would inherit client A's exhausted
/// budget - and any client could rotate the prefix to dodge its own.
#[sqlx::test]
async fn client_supplied_forwarded_prefix_cannot_merge_or_choose_buckets(
    pool: PgPool,
) -> sqlx::Result<()> {
    let proxy_peer = IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1));
    let (issuer, http_client, _signers) = common::spawn_test_issuer().await;
    let state = AppState {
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
        trusted_proxy_ips: Arc::new(vec![proxy_peer.into()]),
        trusted_proxy_hops: 1,
        cors_allowed_origins: Arc::new(Vec::new()),
        rate_limits: TEST_RATE_LIMITS,
    };
    let pool = state.pool.clone();
    let app = router(state);
    common::wait_for_room_in_the_current_window(
        &pool,
        broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS,
        20.0,
    )
    .await;
    let window_at_start =
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await;

    let send_via_proxy = |app: &Router, forwarded_for: &'static str| {
        let app = app.clone();
        async move {
            let mut request = Request::builder()
                .method("POST")
                .uri("/v1/auth/login/start")
                .header("content-type", "application/json")
                .header("x-forwarded-for", forwarded_for)
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({ "email": "nobody@example.com", "opaque_message1": "AA==" }),
                    )
                    .unwrap(),
                ))
                .unwrap();
            request
                .extensions_mut()
                .insert(MockConnectInfo(SocketAddr::new(proxy_peer, 0)));
            let response = app.oneshot(request).await.unwrap();
            response.status()
        }
    };

    // Client A (really 203.0.113.101) exhausts its own budget, each request
    // carrying the forged prefix 198.51.100.200.
    for attempt in 1..=5 {
        let status = send_via_proxy(&app, "198.51.100.200, 203.0.113.101").await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "client A attempt {attempt}"
        );
    }
    let status = send_via_proxy(&app, "198.51.100.200, 203.0.113.101").await;
    assert_eq!(
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "client A's own budget must bind"
    );

    // Client B (really 203.0.113.102) sends the same forged prefix. It must
    // be keyed on what the proxy observed, not on the shared forged value.
    let status = send_via_proxy(&app, "198.51.100.200, 203.0.113.102").await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "a forged, client-supplied X-Forwarded-For prefix must not decide the bucket: \
         client B was throttled by client A's exhausted budget"
    );
    Ok(())
}

/// The same property when the trusted network is a CIDR wide enough to
/// contain real clients: a VPC where the load balancer (10.10.10.1) and two
/// internal callers (10.20.0.5, 10.20.0.6) all live in 10.0.0.0/8. Both
/// callers send the same forged prefix; the proxy appends each one's real
/// address. Neither may be keyed on the forged value.
#[sqlx::test]
async fn clients_inside_a_trusted_cidr_cannot_merge_buckets_via_a_forged_prefix(
    pool: PgPool,
) -> sqlx::Result<()> {
    let proxy_peer = IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1));
    let (issuer, http_client, _signers) = common::spawn_test_issuer().await;
    let state = AppState {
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
        trusted_proxy_ips: Arc::new(vec!["10.0.0.0/8".parse().unwrap()]),
        trusted_proxy_hops: 1,
        cors_allowed_origins: Arc::new(Vec::new()),
        rate_limits: TEST_RATE_LIMITS,
    };
    let pool = state.pool.clone();
    let app = router(state);
    common::wait_for_room_in_the_current_window(
        &pool,
        broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS,
        20.0,
    )
    .await;
    let window_at_start =
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await;

    let send_via_proxy = |app: &Router, forwarded_for: &'static str| {
        let app = app.clone();
        async move {
            let mut request = Request::builder()
                .method("POST")
                .uri("/v1/auth/login/start")
                .header("content-type", "application/json")
                .header("x-forwarded-for", forwarded_for)
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({ "email": "nobody@example.com", "opaque_message1": "AA==" }),
                    )
                    .unwrap(),
                ))
                .unwrap();
            request
                .extensions_mut()
                .insert(MockConnectInfo(SocketAddr::new(proxy_peer, 0)));
            let response = app.oneshot(request).await.unwrap();
            response.status()
        }
    };

    for attempt in 1..=5 {
        let status = send_via_proxy(&app, "198.51.100.200, 10.20.0.5").await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "internal client A attempt {attempt}"
        );
    }
    let status = send_via_proxy(&app, "198.51.100.200, 10.20.0.5").await;
    assert_eq!(
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "internal client A's own budget must bind"
    );

    let status = send_via_proxy(&app, "198.51.100.200, 10.20.0.6").await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "internal client B was throttled by client A's budget: the forged prefix, not the \
         address the proxy observed, decided the bucket"
    );
    Ok(())
}

/// A coordinator bound to `[::]` on a dual-stack Linux socket (the kernel
/// default, `net.ipv6.bindv6only=0`) receives every IPv4 client as
/// `::ffff:a.b.c.d`. Two unrelated IPv4 clients connecting directly - no
/// proxy configured - must not share a rate-limit bucket.
#[sqlx::test]
async fn ipv4_clients_on_a_dual_stack_socket_get_independent_buckets(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (issuer, http_client, _signers) = common::spawn_test_issuer().await;
    let state = AppState {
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
        rate_limits: TEST_RATE_LIMITS,
    };
    let pool = state.pool.clone();
    let app = router(state);
    common::wait_for_room_in_the_current_window(
        &pool,
        broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS,
        20.0,
    )
    .await;
    let window_at_start =
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await;

    let send_from = |app: &Router, v4: Ipv4Addr| {
        let app = app.clone();
        async move {
            let mut request = Request::builder()
                .method("POST")
                .uri("/v1/auth/login/start")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({ "email": "nobody@example.com", "opaque_message1": "AA==" }),
                    )
                    .unwrap(),
                ))
                .unwrap();
            request
                .extensions_mut()
                .insert(MockConnectInfo(SocketAddr::new(
                    IpAddr::V6(v4.to_ipv6_mapped()),
                    40000,
                )));
            let response = app.oneshot(request).await.unwrap();
            response.status()
        }
    };

    let a = Ipv4Addr::new(203, 0, 113, 101);
    let b = Ipv4Addr::new(198, 51, 100, 7);
    for attempt in 1..=5 {
        let status = send_from(&app, a).await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "client A attempt {attempt}"
        );
    }
    let status = send_from(&app, a).await;
    assert_eq!(
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "client A's own budget must bind"
    );

    let status = send_from(&app, b).await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "an unrelated IPv4 client was throttled by client A's budget: v4-mapped addresses \
         collapsed into one bucket"
    );
    Ok(())
}

/// Behind an AWS ALB with client port preservation enabled, every appended
/// entry is `ip:port`. Two different clients behind the same ALB node must
/// not share that node's bucket because the port form failed to parse.
#[sqlx::test]
async fn alb_client_port_entries_keep_clients_in_independent_buckets(
    pool: PgPool,
) -> sqlx::Result<()> {
    let alb_node = IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1));
    let (issuer, http_client, _signers) = common::spawn_test_issuer().await;
    let state = AppState {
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
        trusted_proxy_ips: Arc::new(vec![alb_node.into()]),
        trusted_proxy_hops: 1,
        cors_allowed_origins: Arc::new(Vec::new()),
        rate_limits: TEST_RATE_LIMITS,
    };
    let pool = state.pool.clone();
    let app = router(state);
    common::wait_for_room_in_the_current_window(
        &pool,
        broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS,
        20.0,
    )
    .await;
    let window_at_start =
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await;

    let send_via_alb = |app: &Router, forwarded_for: &'static str| {
        let app = app.clone();
        async move {
            let mut request = Request::builder()
                .method("POST")
                .uri("/v1/auth/login/start")
                .header("content-type", "application/json")
                .header("x-forwarded-for", forwarded_for)
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({ "email": "nobody@example.com", "opaque_message1": "AA==" }),
                    )
                    .unwrap(),
                ))
                .unwrap();
            request
                .extensions_mut()
                .insert(MockConnectInfo(SocketAddr::new(alb_node, 0)));
            let response = app.oneshot(request).await.unwrap();
            response.status()
        }
    };

    // Client A, a new source port on every connection.
    for (attempt, entry) in [
        "203.0.113.101:50001",
        "203.0.113.101:50002",
        "203.0.113.101:50003",
        "203.0.113.101:50004",
        "203.0.113.101:50005",
    ]
    .into_iter()
    .enumerate()
    {
        let status = send_via_alb(&app, entry).await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "client A attempt {}",
            attempt + 1
        );
    }
    let status = send_via_alb(&app, "203.0.113.101:50006").await;
    assert_eq!(
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "client A's own budget must bind across its changing source ports"
    );

    let status = send_via_alb(&app, "203.0.113.102:50001").await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "client B was throttled by client A's budget: the ip:port entry did not parse and \
         both fell back to the ALB node's bucket"
    );
    Ok(())
}

// ---------------------------------------------------------------------
// No new account-enumeration or lockout behavior.
// ---------------------------------------------------------------------

/// Regression check (item 13): the RL-003 fix removes a branch on the
/// login success path - it must not have introduced any *new*
/// distinguishable signal. A correct login's response shape must be
/// identical (same fields, same status) whether or not the account
/// recently crossed the automatic-lock threshold.
#[sqlx::test]
async fn successful_login_response_shape_is_unaffected_by_prior_lockout_history(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let never_locked_email = "never-locked@example.com";
    let previously_locked_email = "previously-locked@example.com";
    let password = b"enumeration regression password";
    let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 70));
    // `donor_message3`/`finish_with_message3_from` each make their own
    // `login/start` call - driving the account to its lock threshold
    // needs its own set of IPs, distinct from the one reserved for the
    // final legitimate check below, or that check's own `login/start`
    // would itself be rejected by the per-IP dimension before the
    // account-level assertion this test targets is ever reached.
    let donor_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 79));
    let noise_ips: [IpAddr; 5] = [
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 81)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 82)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 83)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 84)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 85)),
    ];
    let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 80));

    register_user_from(&app, never_locked_email, password, ip_a).await;
    register_user_from(&app, previously_locked_email, password, donor_ip).await;

    let donor = donor_message3(&app, previously_locked_email, password, donor_ip).await;
    for noise_ip in noise_ips {
        finish_with_message3_from(&app, previously_locked_email, &donor, noise_ip).await;
    }

    let (status_never, body_never) =
        login_finish_only_from(&app, never_locked_email, password, ip_a).await;
    let (status_previously, body_previously) =
        login_finish_only_from(&app, previously_locked_email, password, ip_b).await;

    assert_eq!(status_never, StatusCode::OK);
    assert_eq!(status_previously, StatusCode::OK);
    let never_keys: std::collections::BTreeSet<_> =
        body_never.as_object().unwrap().keys().collect();
    let previously_keys: std::collections::BTreeSet<_> =
        body_previously.as_object().unwrap().keys().collect();
    assert_eq!(
        never_keys, previously_keys,
        "the response shape must not differ based on lockout history - \
         both must be an ordinary, identical-shaped success response"
    );
    Ok(())
}

/// Regression check (item 13), recovery side: the wrong-secret vs
/// no-account/no-recovery-secret indistinguishability
/// (`tests/recovery_tests.rs`'s own existing test) is unaffected by the
/// reordering fix - re-confirmed here against a *locked* account
/// specifically, since that's the new state this revision introduces
/// (time-boxed rather than permanent). The locked/not-yet-locked
/// distinction itself (`recovery_locked` vs `recovery_invalid`) is a
/// pre-existing characteristic of this endpoint, unchanged by this
/// revision - not newly introduced, and out of this task's scope to
/// revisit unilaterally.
#[sqlx::test]
async fn recovery_error_response_shape_is_unaffected_by_the_reordering_fix(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "recovery-enum-regression@example.com";
    let password = b"another regression password";
    // `register/finish` and `recovery/redeem` share the "expensive" tier's
    // per-client budget (5/60s) - setup (which calls register/finish
    // once) and the redeem sequence below need separate IPs so neither
    // exhausts the other's budget before this test's real assertions run.
    let setup_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
    let redeem_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91));
    let final_check_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 92));

    register_user_from(&app, email, password, setup_ip).await;
    let (session_id, dpop_key) = login_user_from_real(&app, email, password, setup_ip).await;
    register_recovery_secret_from(&app, &session_id, &dpop_key, setup_ip).await;

    for _ in 0..5 {
        send_from(
            &app,
            "POST",
            "/v1/auth/recovery/redeem",
            Some(redeem_body(email, "wrong")),
            None,
            redeem_ip,
        )
        .await;
    }

    let (status, body) = send_from(
        &app,
        "POST",
        "/v1/auth/recovery/redeem",
        Some(redeem_body(email, "still-wrong")),
        None,
        final_check_ip,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let keys: Vec<_> = body.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        vec!["error_code", "message"],
        "the error response shape must be exactly the established \
         {{error_code, message}} contract, no new field introduced by this \
         revision's changes: {body:?}"
    );
    Ok(())
}

/// RL-003, deterministic: the ordering the concurrent test above leaves to
/// the scheduler, forced. The real owner's `login/start` happens, then an
/// attacker's 5 failures complete (reaching the lockout threshold), then
/// the owner's `login/finish` with a correct proof. A valid proof must
/// still succeed: the failed-attempt lock never blocks the true owner
/// (docs/RATE_LIMITING_DECISIONS.md §4, Policy A), and an unauthenticated
/// caller must not be able to cancel the owner's in-flight login.
#[sqlx::test]
async fn owner_login_in_flight_across_the_lockout_threshold_still_succeeds(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);
    let email = "in-flight-owner@example.com";
    let password = b"the real owner's actual password";
    let donor_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    register_user_from(&app, email, password, donor_ip).await;
    let donor = donor_message3(&app, email, password, donor_ip).await;

    // Owner: login/start, holding the flow open.
    let owner_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_login_start(&mut rng, password).unwrap();
    let (_, body) = send_from(
        &app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
        owner_ip,
    )
    .await;
    let login_id = body["login_id"].as_str().unwrap().to_string();
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());
    let (msg3, ..) = client_login_finish(&mut rng, client_state, password, &msg2).unwrap();

    // Attacker: 5 failures from distinct addresses, reaching the threshold.
    for i in 0..5u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 30 + i));
        let (status, _) = finish_with_message3_from(&app, email, &donor, ip).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "attacker attempt {}",
            i + 1
        );
    }

    // Owner: login/finish with the correct proof.
    let proof = create_dpop_proof(
        &random_signing_key(),
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    let (status, body) = send_from(
        &app,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(&msg3) })),
        Some(&proof),
        owner_ip,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the owner's correct login, begun before an attacker reached the lockout threshold, \
         was refused: {body}"
    );
    Ok(())
}
