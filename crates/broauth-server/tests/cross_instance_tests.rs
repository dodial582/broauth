//! Real, database-backed integration tests proving the multi-instance
//! guarantee this task exists to fix: DPoP replay protection, rate
//! limiting, and registration/login flow correlation must all hold across
//! two *independent* `broauth-server` instances sharing one Postgres
//! database, not just within a single process (docs/AUDIT_NOTES.md's
//! consolidated gap list named this explicitly; `docs/DESIGN_DELTA.md`
//! has the full account of the fix).
//!
//! "Two independent instances" here means two separately-built `Router`s
//! (`instance_a`/`instance_b` in every test below), each from its own
//! `router(state.clone())` call. This is a faithful simulation, not a
//! shortcut: `AppState` (`src/state.rs`) now carries no per-process field
//! at all - `pool: PgPool` is internally connection-pooled and safe to
//! share, `issuer`/`at_rest_identity` are `Arc`-wrapped immutable
//! configuration a real deployment's two processes would load identically
//! from the same secrets directory, and `http_client` is a cheap,
//! connection-pooled `reqwest::Client`. Two clones of one `AppState`
//! therefore behave exactly like two real, separately-running processes
//! that happen to load the same configuration and point at the same
//! database - the only thing this test setup *cannot* recreate is a
//! second OS process, and nothing under test here depends on that. Before
//! this task's fix, this exact test setup would have been meaningless:
//! `jti_cache`/`flow` were `Arc<Mutex<...>>` fields on `AppState` itself,
//! so even two clones of the same `AppState` would have shared them
//! trivially, masking the real bug (two *separately started* processes,
//! each with its own fresh `JtiReplayCache::new(...)`, would not have
//! shared anything). Cloning `AppState` only proves something now
//! *because* every remaining piece of state it carries is durable and
//! external, not in-process.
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
use broauth_server::rate_limit::LOGIN_RATE_LIMIT;
use broauth_server::routes::router;
use broauth_server::state::AppState;
use broauth_token::create_dpop_proof;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use rand_core::RngCore;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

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
    test_state_with(pool, TEST_RATE_LIMITS).await
}

async fn test_state_with(
    pool: PgPool,
    rate_limits: broauth_server::rate_limit::RateLimitConfig,
) -> (AppState, common::SignerGuard) {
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
            rate_limits,
        },
        signers,
    )
}

/// This file simulates "the same client" hitting two different instances
/// (`instance_a`/`instance_b`), so every call uses this one fixed address
/// (RFC 5737 `TEST-NET-3`) - both instances must land the identical
/// caller in the identical per-client bucket for the cross-instance
/// assertions below to mean what they say.
const SIMULATED_CLIENT_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200));

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    dpop: Option<&str>,
    admin_credential: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(proof) = dpop {
        builder = builder.header("DPoP", proof);
    }
    if let Some(cred) = admin_credential {
        builder = builder.header("X-Admin-Credential", cred);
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
        .insert(MockConnectInfo(SocketAddr::new(SIMULATED_CLIENT_IP, 0)));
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

async fn register_user(app: &Router, email: &str, password: &[u8]) {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_register_start(&mut rng, password).unwrap();
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/register/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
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
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register/finish: {body:?}");
}

/// (a) A DPoP proof's `jti` seen by instance A must be rejected by
/// instance B.
///
/// `/v1/admin/users` is used deliberately, not `/v1/me`: `AdminSession`
/// checks a fresh DPoP proof *before* it ever looks at the
/// `X-Admin-Credential` header (`src/admin.rs`), so sending no credential
/// header at all isolates exactly one signal - whether the DPoP check
/// itself passed - from everything else `AdminSession` would otherwise
/// also reject on. Instance A, seeing this `jti` for the first time,
/// passes the DPoP check and fails one step later on the missing
/// credential (`admin_invalid`). Instance B, handed the *identical* proof
/// (same `jti`) and never having processed a request of its own, only
/// fails at the DPoP step itself (`dpop_invalid`) if - and only if - it
/// can see that instance A already consumed that `jti`. If replay state
/// were still per-process, instance B would have no record of it, the
/// DPoP check would pass again, and this request would fail the exact
/// same way instance A's did.
#[sqlx::test]
async fn dpop_jti_seen_by_instance_a_is_rejected_by_instance_b(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let instance_a = router(state.clone());
    let instance_b = router(state.clone());

    let key = random_signing_key();
    let proof = create_dpop_proof(&key, "GET", "https://broauth.test/v1/admin/users");

    let (status_a, body_a) = send(
        &instance_a,
        "GET",
        "/v1/admin/users",
        None,
        Some(&proof),
        None,
    )
    .await;
    assert_eq!(status_a, StatusCode::UNAUTHORIZED, "{body_a:?}");
    assert_eq!(
        body_a["error_code"], "admin_invalid",
        "instance A must get past its own fresh DPoP check and fail on the missing credential: {body_a:?}"
    );

    let (status_b, body_b) = send(
        &instance_b,
        "GET",
        "/v1/admin/users",
        None,
        Some(&proof),
        None,
    )
    .await;
    assert_eq!(status_b, StatusCode::UNAUTHORIZED, "{body_b:?}");
    assert_eq!(
        body_b["error_code"], "dpop_invalid",
        "instance B must detect the replayed jti via the shared dpop_jti_replay table: {body_b:?}"
    );
    Ok(())
}

/// (b) A rate limit exhausted on instance A must be enforced by instance
/// B for the very next request, on that same bucket - the counter lives
/// in `rate_limit_counters` (Postgres), not in either instance's memory.
#[sqlx::test]
async fn rate_limit_hit_on_instance_a_is_enforced_by_instance_b(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let instance_a = router(state.clone());
    let pool = state.pool.clone();
    let instance_b = router(state.clone());
    // Spend the budget inside ONE fixed window (DESIGN_DELTA #176).
    common::wait_for_room_in_the_current_window(
        &pool,
        broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS,
        20.0,
    )
    .await;
    let window_at_start =
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await;

    let garbage_body = json!({ "email": "nobody@example.com", "opaque_message1": "AA==" });

    for attempt in 1..=LOGIN_RATE_LIMIT {
        let (status, body) = send(
            &instance_a,
            "POST",
            "/v1/auth/login/start",
            Some(garbage_body.clone()),
            None,
            None,
        )
        .await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "instance A attempt {attempt} of {LOGIN_RATE_LIMIT} must not be rate limited yet: {body:?}"
        );
    }

    // The bucket ("login:/v1/auth/login/start") is now exhausted entirely
    // via instance A. Instance B never saw any of those requests.
    let (status, body) = send(
        &instance_b,
        "POST",
        "/v1/auth/login/start",
        Some(garbage_body),
        None,
        None,
    )
    .await;
    assert_eq!(
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "instance B: {body:?}"
    );
    assert_eq!(body["error_code"], "rate_limited");
    Ok(())
}

/// (b2) RL-002/RL-007, extended to the new service-protection layer
/// (docs/RATE_LIMITING_DECISIONS.md revision 2): the token bucket in
/// `service_protection_buckets` must be shared across instances exactly
/// like the per-client counter in (b) above - it lives in Postgres, not
/// either instance's memory. Exhausted via many distinct simulated IPs on
/// instance A (so no single per-client bucket binds first), then
/// confirmed still exhausted on instance B, which never itself handled
/// any of those requests.
#[sqlx::test]
async fn service_protection_bucket_exhausted_on_instance_a_is_enforced_by_instance_b(
    pool: PgPool,
) -> sqlx::Result<()> {
    // Zero refill for this test only. With the production-ratio refill
    // (250/60/s) the exhaustion loop races the bucket's own refill: it drained
    // the bucket in ~1.46s locally (right at the ~1.44s margin) and lost the
    // race on a slower CI runner, where refill kept a token available and
    // instance B saw 400 (handler) instead of 429 (limiter). Cross-instance
    // shared enforcement - what this test checks - does not depend on refill;
    // refill is exercised by the other tests in this file.
    let no_refill = broauth_server::rate_limit::RateLimitConfig {
        service_cheap_refill_per_second: 0.0,
        ..TEST_RATE_LIMITS
    };
    let (state, _secrets) = test_state_with(pool, no_refill).await;
    let instance_a = router(state.clone());
    let instance_b = router(state.clone());

    for i in 0..(TEST_RATE_LIMITS.service_cheap_capacity as u32 + 5) {
        let ip = IpAddr::V4(Ipv4Addr::new(
            10,
            ((i / 65536) % 256) as u8,
            ((i / 256) % 256) as u8,
            (i % 256) as u8,
        ));
        let mut request = Request::builder()
            .method("POST")
            .uri("/v1/auth/register/start")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(
                    &json!({ "email": format!("cross{i}@example.com"), "opaque_message1": "AA==" }),
                )
                .unwrap(),
            ))
            .unwrap();
        request
            .extensions_mut()
            .insert(MockConnectInfo(SocketAddr::new(ip, 0)));
        instance_a.clone().oneshot(request).await.unwrap();
    }

    // A fresh IP on instance B - its own per-client bucket is untouched;
    // only the shared service-protection bucket can be what rejects it.
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/auth/register/start")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(
                &json!({ "email": "cross-b@example.com", "opaque_message1": "AA==" }),
            )
            .unwrap(),
        ))
        .unwrap();
    request
        .extensions_mut()
        .insert(MockConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 250, 250, 250)),
            0,
        )));
    let response = instance_b.oneshot(request).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "the service-protection bucket exhausted entirely via instance A \
         must still be enforced by instance B, which never itself \
         processed any of those requests - it lives in Postgres, not \
         either instance's memory"
    );
    Ok(())
}

/// (b3) The account-dimension lockout counters (`users.failed_login_attempts`/
/// `locked_until`) are new this revision (docs/RATE_LIMITING_DECISIONS.md
/// §3) and must be just as cross-instance-consistent as the older
/// per-client bucket - they always lived in Postgres via `UserRepository`,
/// but this is the first test to state that guarantee explicitly for the
/// account dimension specifically, not just infer it from (b) above.
#[sqlx::test]
async fn account_lockout_state_started_on_instance_a_is_visible_on_instance_b(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let instance_a = router(state.clone());
    let instance_b = router(state.clone());

    let email = "cross-instance-lockout@example.com";
    let password = b"correct horse battery staple";
    register_user(&instance_a, email, password).await;

    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_login_start(&mut rng, password).unwrap();
    let (status, body) = send(
        &instance_a,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let login_id = body["login_id"].as_str().unwrap().to_string();
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());
    let (msg3, ..) = client_login_finish(&mut rng, client_state, password, &msg2).unwrap();

    // A deliberately wrong finalization message against the real login_id
    // - `server_login_finish` rejects it, incrementing the account's
    // failed-attempt counter via instance A.
    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    let mut tampered = msg3.clone();
    tampered[0] ^= 0xFF;
    let (status, _) = send(
        &instance_a,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(&tampered) })),
        Some(&proof),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let row = broauth_server::repository::UserRepository::new(&state.pool)
        .find_by_email(email)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.failed_login_attempts, 1,
        "the failed attempt recorded via instance A must be visible \
         through the same shared pool instance B also uses"
    );

    // A second wrong attempt, this time driven through instance B - a
    // fresh login_id, since `take_login` consumes the correlation row
    // regardless of the finish outcome. Proves the counter accumulates
    // correctly *across* instances in both directions, not just that
    // instance B can read what instance A wrote.
    let (msg1_b, client_state_b) = client_login_start(&mut rng, password).unwrap();
    let (status, body) = send(
        &instance_b,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1_b) })),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let login_id_b = body["login_id"].as_str().unwrap().to_string();
    let msg2_b = unb64(body["opaque_message2"].as_str().unwrap());
    let (msg3_b, ..) = client_login_finish(&mut rng, client_state_b, password, &msg2_b).unwrap();
    let mut tampered_b = msg3_b.clone();
    tampered_b[0] ^= 0xFF;
    let proof_b = create_dpop_proof(
        &random_signing_key(),
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    let (status, _) = send(
        &instance_b,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id_b, "opaque_message3": b64(&tampered_b) })),
        Some(&proof_b),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let row = broauth_server::repository::UserRepository::new(&state.pool)
        .find_by_email(email)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.failed_login_attempts, 2,
        "a failed attempt driven through instance B must accumulate onto \
         the same account counter instance A already wrote to - proven \
         directly against the database"
    );
    Ok(())
}

/// (c) A login flow's correlation id, started on instance A, must
/// complete on instance B - `ServerLoginState` round-trips through
/// `login_flow_correlation` (Postgres), not an in-process map instance B
/// could never have seen. A correlation id instance B was never handed by
/// instance A (or anyone) must still be rejected, not silently accepted -
/// this is real correlation state, not "any id lets you through."
#[sqlx::test]
async fn login_flow_started_on_instance_a_completes_on_instance_b(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let instance_a = router(state.clone());
    let instance_b = router(state.clone());

    let email = "cross-instance@example.com";
    let password = b"correct horse battery staple";
    register_user(&instance_a, email, password).await;

    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_login_start(&mut rng, password).unwrap();
    let (status, body) = send(
        &instance_a,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "login/start on instance A: {body:?}"
    );
    let login_id = body["login_id"].as_str().unwrap().to_string();
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());
    let (msg3, _session_key, _export_key) =
        client_login_finish(&mut rng, client_state, password, &msg2).unwrap();

    // login/finish runs on instance B - a Router that never itself called
    // login/start and has no in-process record of `login_id` at all.
    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    let (status, body) = send(
        &instance_b,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(&msg3) })),
        Some(&proof),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "login/finish on instance B: {body:?}"
    );
    assert!(body["session_id"].as_str().is_some(), "{body:?}");

    // Negative control: a correlation id nobody ever started, presented
    // to instance B, is rejected - the shared table enforces a real
    // one-time correlation, it does not just let any id through.
    let unknown_login_id = Uuid::new_v4();
    let stray_proof = create_dpop_proof(
        &random_signing_key(),
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    let (status, body) = send(
        &instance_b,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": unknown_login_id.to_string(), "opaque_message3": b64(&msg3) })),
        Some(&stray_proof),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body:?}");
    assert_eq!(body["error_code"], "authentication_failed");
    Ok(())
}
