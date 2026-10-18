//! Real, database-backed integration tests proving the per-route-group
//! rate limiting (`docs/NEXT_PHASE_PLAN.md`'s rate-limiting gap,
//! `src/rate_limit.rs`) actually returns `429 Too Many Requests` at the
//! defined threshold - against the *real*, rate-limited
//! `broauth_server::routes::router`, unlike every other test file in this
//! crate (which deliberately uses `router_without_rate_limits` to test
//! unrelated logic without being confounded by this same-numbered budget
//! - see that function's own doc comment).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_server::rate_limit::{DEFAULT_RATE_LIMIT, LOGIN_RATE_LIMIT};
use broauth_server::routes::router;
use broauth_server::state::AppState;
use http_body_util::BodyExt;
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

/// Every `send()` call that doesn't care about the caller's identity uses
/// this fixed address (RFC 5737 `TEST-NET-3`, never a real routable host) -
/// keeps every existing single-client test in this file exercising exactly
/// one rate-limit bucket, same as before `ConnectInfo` existed here.
const DEFAULT_TEST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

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

async fn send(app: &Router, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    send_from(app, method, path, body, DEFAULT_TEST_IP).await
}

/// Same as `send`, but lets the caller pick which IP the request appears to
/// come from - `rate_limit::login_tier`/`admin_tier`/`default_tier` extract
/// this via `ConnectInfo<SocketAddr>`, which in production comes from
/// `into_make_service_with_connect_info` (real TCP peer) but in a `oneshot`
/// test has no real socket to read, so it's supplied directly via
/// `MockConnectInfo` - the same public, axum-documented mechanism
/// `ConnectInfo`'s own extractor falls back to when no real connection
/// exists (`axum::extract::connect_info` module docs).
async fn send_from(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    ip: IpAddr,
) -> (StatusCode, Value) {
    let builder = Request::builder().method(method).uri(path);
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

/// The core requirement under test: exactly `LOGIN_RATE_LIMIT` requests
/// to a login-group endpoint go through (whatever their own status code
/// - the rate limiter sits *outside* request validation entirely, so a
/// deliberately minimal/garbage body still consumes budget, proving the
/// limiter itself, not the handler behind it), and the very next one is
/// rejected with a real `429`.
#[sqlx::test]
async fn login_start_returns_429_after_exceeding_the_rate_limit(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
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

    let garbage_body = json!({ "email": "nobody@example.com", "opaque_message1": "AA==" });

    for attempt in 1..=LOGIN_RATE_LIMIT {
        let (status, body) = send(
            &app,
            "POST",
            "/v1/auth/login/start",
            Some(garbage_body.clone()),
        )
        .await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "attempt {attempt} of {LOGIN_RATE_LIMIT} must not be rate limited yet: {body:?}"
        );
    }

    let (status, body) = send(&app, "POST", "/v1/auth/login/start", Some(garbage_body)).await;
    assert_eq!(
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body:?}");
    assert_eq!(body["error_code"], "rate_limited");
    Ok(())
}

/// The recovery endpoint required by name: `/v1/auth/recovery/redeem` is
/// in the same login-group tier and shares its budget.
#[sqlx::test]
async fn recovery_redeem_returns_429_after_exceeding_the_rate_limit(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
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

    let garbage_body = json!({
        "email": "nobody@example.com",
        "recovery_secret": "whatever",
        "device_pk": URL_SAFE_NO_PAD.encode([0u8; 32]),
        "claims": {},
    });

    for attempt in 1..=LOGIN_RATE_LIMIT {
        let (status, body) = send(
            &app,
            "POST",
            "/v1/auth/recovery/redeem",
            Some(garbage_body.clone()),
        )
        .await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "attempt {attempt} of {LOGIN_RATE_LIMIT} must not be rate limited yet: {body:?}"
        );
    }

    let (status, body) = send(&app, "POST", "/v1/auth/recovery/redeem", Some(garbage_body)).await;
    assert_eq!(
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body:?}");
    assert_eq!(body["error_code"], "rate_limited");
    Ok(())
}

/// A real, measured finding this test exists specifically to pin down
/// (`docs/DESIGN_DELTA.md`'s rate-limiting entry has the full account):
/// axum's `Router::layer` applies the given layer *independently to each
/// matched route* (confirmed by reading `PathRouter::layer`'s own source
/// - it calls `.layer(layer.clone())` once per route, and
/// `RateLimitLayer::layer` constructs a *fresh* `RateLimit` state on every
/// call), not once to the whole router as a shared unit. So two different
/// routes in the same tier - `login/start` and `register/start` here -
/// each get their *own independent* `LOGIN_RATE_LIMIT`-sized budget, not
/// one budget shared across the tier. This proves that real behavior
/// directly: exhausting `login/start`'s budget does not touch
/// `register/start`'s separate one, and each endpoint's own limit still
/// genuinely works.
#[sqlx::test]
async fn each_login_group_route_enforces_its_own_independent_budget(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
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

    for attempt in 1..=LOGIN_RATE_LIMIT {
        let (status, body) = send(
            &app,
            "POST",
            "/v1/auth/login/start",
            Some(json!({ "email": "nobody@example.com", "opaque_message1": "AA==" })),
        )
        .await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "login/start attempt {attempt}: {body:?}"
        );
    }
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": "nobody@example.com", "opaque_message1": "AA==" })),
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
        "login/start: {body:?}"
    );

    // register/start's own budget is untouched by login/start's exhaustion.
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/register/start",
        Some(json!({ "email": "still-fine@example.com", "opaque_message1": "AA==" })),
    )
    .await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "register/start must have its own independent budget: {body:?}"
    );
    Ok(())
}

/// The admin tier is a *separate* budget from login's - proves the three
/// tiers don't leak into each other, per this task's own "a separate,
/// stricter limit" requirement. Exhausts login's tighter budget first,
/// then confirms an (unauthenticated, so `401`-not-`429`) admin request
/// still goes through on its own, untouched budget.
#[sqlx::test]
async fn admin_tier_has_an_independent_budget_from_login(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    for _ in 0..=LOGIN_RATE_LIMIT {
        send(
            &app,
            "POST",
            "/v1/auth/login/start",
            Some(json!({ "email": "nobody@example.com", "opaque_message1": "AA==" })),
        )
        .await;
    }

    // Login's budget is now exhausted; the admin tier is untouched.
    let (status, body) = send(&app, "GET", "/v1/admin/users", None).await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "admin tier must not share login's exhausted budget: {body:?}"
    );
    Ok(())
}

/// THE REGRESSION TEST for the real production-readiness-audit finding
/// (docs/PRODUCTION_READINESS.md area T, downgraded PASS -> BROKEN): the
/// bucket used to be keyed on `"{tier}:{matched_path}"` alone - every
/// caller hitting the same route shared one budget, so one anonymous
/// attacker exhausting it locked out every other real user of the
/// deployment. Live-reproduced against the running container: 5 garbage
/// requests from one source got an unrelated well-formed request from a
/// *different* caller rejected with 429. This proves the fix at the same
/// layer: client A (one IP) exhausts login-tier's budget; client B (a
/// distinct IP) must still get through right after.
#[sqlx::test]
async fn a_different_client_ip_is_not_rate_limited_by_another_clients_traffic(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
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

    let attacker_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66));
    let victim_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    let garbage_body = json!({ "email": "nobody@example.com", "opaque_message1": "AA==" });

    // Attacker exhausts their own budget on /v1/auth/login/start.
    for attempt in 1..=LOGIN_RATE_LIMIT {
        let (status, body) = send_from(
            &app,
            "POST",
            "/v1/auth/login/start",
            Some(garbage_body.clone()),
            attacker_ip,
        )
        .await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "attacker's own attempt {attempt} of {LOGIN_RATE_LIMIT} must not be rate limited yet: {body:?}"
        );
    }
    let (status, body) = send_from(
        &app,
        "POST",
        "/v1/auth/login/start",
        Some(garbage_body.clone()),
        attacker_ip,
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
        "attacker must be rate limited on their own budget: {body:?}"
    );

    // The bug: a well-formed request from a genuinely different caller,
    // right after, must NOT be caught by the attacker's exhausted bucket.
    let (status, body) = send_from(
        &app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": "victim@example.com", "opaque_message1": "AA==" })),
        victim_ip,
    )
    .await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "a different client IP must not share the attacker's exhausted bucket: {body:?}"
    );
    Ok(())
}

/// The per-client fix must not have quietly turned per-client limiting off
/// by, say, always taking the `min` with a huge global ceiling that never
/// binds - a single source hammering the login tier past its own limit
/// must still be rejected, and cheaply so it doesn't cost this test a
/// full-tier's worth of the global ceiling to prove.
#[sqlx::test]
async fn a_single_source_is_still_rate_limited_on_its_own_budget(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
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
    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));

    for _ in 1..=LOGIN_RATE_LIMIT {
        send_from(
            &app,
            "POST",
            "/v1/auth/login/start",
            Some(json!({ "email": "nobody@example.com", "opaque_message1": "AA==" })),
            ip,
        )
        .await;
    }
    let (status, body) = send_from(
        &app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": "nobody@example.com", "opaque_message1": "AA==" })),
        ip,
    )
    .await;
    assert_eq!(
        common::current_window(&pool, broauth_server::rate_limit::LOGIN_RATE_WINDOW_SECONDS).await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body:?}");
    Ok(())
}

/// The service-protection layer (revision 2, docs/RATE_LIMITING_DECISIONS.md
/// §2/§3): even spread across many distinct client IPs (so no single
/// per-client bucket ever binds), a route's *aggregate* traffic must
/// still be bounded once it crosses the "cheap" resource class's token
/// bucket capacity - the backstop against a distributed flood, not just a
/// single-source one. Uses `register/start` (a separate independent
/// per-client budget from `login/start`, per the existing
/// per-route-independence test above; both still share the *same* "cheap"
/// resource-class bucket, which is what this test exercises) so this
/// doesn't collide with the other tests' use of `login/start`.
///
/// Sends well past `TEST_RATE_LIMITS.service_cheap_capacity` (not exactly at the boundary)
/// deliberately - unlike the old fixed-window ceiling, this bucket
/// refills continuously in real wall-clock time while this test's own
/// sequential real HTTP+Postgres round trips are running, so an
/// exact-boundary assertion would be flaky by construction under the new
/// mechanism. Asserts the *shape* of the property (aggregate demand well
/// past capacity gets rejected) rather than an exact request count.
#[sqlx::test]
async fn distributed_clients_still_hit_the_service_protection_ceiling(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let overshoot = (TEST_RATE_LIMITS.service_cheap_capacity as u32) * 2;
    let mut rejected = 0u32;
    for i in 0..overshoot {
        // A fresh IP per request - each stays far under its own per-client
        // limit, so only the service-protection bucket can be what
        // eventually rejects.
        let ip = IpAddr::V4(Ipv4Addr::new(
            10,
            ((i / 65536) % 256) as u8,
            ((i / 256) % 256) as u8,
            (i % 256) as u8,
        ));
        let (status, _) = send_from(
            &app,
            "POST",
            "/v1/auth/register/start",
            Some(json!({ "email": format!("user{i}@example.com"), "opaque_message1": "AA==" })),
            ip,
        )
        .await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            rejected += 1;
        }
    }
    let capacity = TEST_RATE_LIMITS.service_cheap_capacity;
    assert!(
        rejected > 0,
        "sending {overshoot} requests (2x the cheap resource class's own \
         capacity of {capacity}), each from a distinct IP, \
         must eventually trigger the service-protection ceiling - none \
         were rejected"
    );
    Ok(())
}

/// The continuous-refill property itself, the actual point of replacing
/// the old discrete 60-second window (docs/RATE_LIMITING_FALSIFICATION_RESULTS.md's
/// simulated 1.2s-vs-60s recovery-latency finding, now checked against
/// the real Postgres-backed mechanism): after the cheap resource class is
/// exhausted, waiting for a real, short amount of wall-clock time - far
/// less than the old window's 60 seconds - must be enough for at least
/// one more request to succeed, proving recovery does not wait for a
/// discrete window boundary.
#[sqlx::test]
async fn service_protection_bucket_recovers_within_seconds_not_a_60_second_window(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    // Exhaust the cheap resource class.
    for i in 0..(TEST_RATE_LIMITS.service_cheap_capacity as u32 + 5) {
        let ip = IpAddr::V4(Ipv4Addr::new(
            10,
            ((i / 65536) % 256) as u8,
            ((i / 256) % 256) as u8,
            (i % 256) as u8,
        ));
        send_from(
            &app,
            "POST",
            "/v1/auth/register/start",
            Some(json!({ "email": format!("exhaust{i}@example.com"), "opaque_message1": "AA==" })),
            ip,
        )
        .await;
    }

    // Enough real time for several tokens to refill at
    // TEST_RATE_LIMITS.service_cheap_refill_per_second, far short of the old 60s window.
    let wait_seconds = (3.0 / TEST_RATE_LIMITS.service_cheap_refill_per_second).max(1.0);
    tokio::time::sleep(std::time::Duration::from_secs_f64(wait_seconds)).await;

    let ip = IpAddr::V4(Ipv4Addr::new(10, 250, 250, 250));
    let (status, body) = send_from(
        &app,
        "POST",
        "/v1/auth/register/start",
        Some(json!({ "email": "recovered@example.com", "opaque_message1": "AA==" })),
        ip,
    )
    .await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "after waiting {wait_seconds:.1}s (well short of the old 60s window) \
         for tokens to refill, a fresh request must succeed: {body:?}"
    );
    Ok(())
}

/// THE REGRESSION TEST for the resource-server throughput barrier
/// (docs/ACCESS_TOKEN_FORMAT.md §3). `/v1/oidc/introspect` used to sit on the
/// default tier, so a resource server - which must introspect once per
/// protected request, because BroAuth's access token is opaque - got
/// `DEFAULT_RATE_LIMIT` (100/60s) from its single IP: 1.67 req/s, which made
/// the integration path this project ships worked examples for unusable. It
/// was found by a latency measurement failing with 429 before it could
/// collect one sample. This proves the route now has a budget a real resource
/// server can actually use.
#[sqlx::test]
async fn introspection_is_not_capped_at_the_default_tiers_budget(pool: PgPool) -> sqlx::Result<()> {
    let (mut state, _secrets) = test_state(pool).await;
    // Since DESIGN_DELTA #175 only an authenticated protected resource may
    // introspect, so this authenticates as one and requires 200 - asserting
    // only "not 429" would pass vacuously on a stream of 401s.
    let (registry, authorization) = one_resource_server();
    state.resource_servers = std::sync::Arc::new(registry);
    let app = router(state);

    // Comfortably past DEFAULT_RATE_LIMIT (100), while staying under this
    // file's TEST_RATE_LIMITS service-protection capacity (250) so that what
    // is being measured is the per-client tier and not the shared bucket.
    let attempts = DEFAULT_RATE_LIMIT + 50;
    for i in 0..attempts {
        let request = Request::builder()
            .method("POST")
            .uri("/v1/oidc/introspect")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("authorization", &authorization)
            .body(Body::from("token=00000000-0000-4000-8000-000000000000"))
            .unwrap();
        // Without a client address the rate-limit middleware fails with 500
        // before the handler runs; before DESIGN_DELTA #175 this test sent no
        // address and passed on 150 consecutive 500s.
        let mut request = request;
        request
            .extensions_mut()
            .insert(MockConnectInfo(SocketAddr::new(DEFAULT_TEST_IP, 0)));
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "introspection request {i} of {attempts} was rate limited; a resource server \
             calls this once per protected request, so the default tier's 100/60s \
             (1.67 req/s) is not a usable budget for it"
        );
    }
    Ok(())
}

/// A registry with one protected resource, and the `Authorization` header it
/// authenticates with (RFC 6749 §2.3.1).
fn one_resource_server() -> (
    broauth_server::resource_servers::ResourceServerRegistry,
    String,
) {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let (id, secret) = (
        "https://api.example",
        "rate-limit-test-secret-0123456789abcdef",
    );
    let hex: String = Sha256::digest(secret.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let registry = broauth_server::resource_servers::ResourceServerRegistry::from_json(&format!(
        r#"[{{"resource":"{id}","secret_sha256":"{hex}"}}]"#
    ))
    .unwrap();
    let enc = |v: &str| url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
    let header = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", enc(id), enc(secret)))
    );
    (registry, header)
}

/// Failed authentication is not free: unauthenticated or wrong-credential
/// introspection attempts are metered like any other request, so guessing a
/// resource server's secret (or scanning tokens without one) is throttled.
#[sqlx::test]
async fn failed_introspection_authentication_still_consumes_rate_budget(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (mut state, _secrets) = test_state(pool).await;
    let (registry, _good) = one_resource_server();
    state.resource_servers = std::sync::Arc::new(registry);
    let app = router(state);

    let mut saw_401 = false;
    let mut saw_429 = false;
    // Past TEST_RATE_LIMITS' shared cheap-service capacity (250).
    for _ in 0..300 {
        let request = Request::builder()
            .method("POST")
            .uri("/v1/oidc/introspect")
            .header("content-type", "application/x-www-form-urlencoded")
            .header(
                "authorization",
                "Basic aHR0cHM6Ly9hcGkuZXhhbXBsZTp3cm9uZw==",
            )
            .body(Body::from("token=00000000-0000-4000-8000-000000000000"))
            .unwrap();
        let mut request = request;
        request
            .extensions_mut()
            .insert(MockConnectInfo(SocketAddr::new(DEFAULT_TEST_IP, 0)));
        match app.clone().oneshot(request).await.unwrap().status() {
            StatusCode::UNAUTHORIZED => saw_401 = true,
            StatusCode::TOO_MANY_REQUESTS => {
                saw_429 = true;
                break;
            }
            other => panic!("a wrong-credential introspection returned {other}"),
        }
    }
    assert!(saw_401, "wrong credentials must be refused with 401 first");
    assert!(
        saw_429,
        "a flood of failed authentications must eventually be rate limited"
    );
    Ok(())
}

/// The loosened budget must not have leaked onto the browser-facing tier.
#[sqlx::test]
async fn the_machine_tier_budget_does_not_apply_to_default_tier_routes(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let pool = state.pool.clone();
    let app = router(state);
    // Spend the budget inside ONE fixed window (DESIGN_DELTA #176).
    common::wait_for_room_in_the_current_window(
        &pool,
        broauth_server::rate_limit::DEFAULT_RATE_WINDOW_SECONDS,
        20.0,
    )
    .await;
    let window_at_start = common::current_window(
        &pool,
        broauth_server::rate_limit::DEFAULT_RATE_WINDOW_SECONDS,
    )
    .await;

    // `/v1/oidc/userinfo` stays on the default tier: past 100 requests from
    // one IP it must still shut the caller out.
    let mut saw_429 = false;
    for _ in 0..(DEFAULT_RATE_LIMIT + 5) {
        let (status, _) = send(&app, "GET", "/v1/oidc/userinfo", None).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
    }
    assert_eq!(
        common::current_window(
            &pool,
            broauth_server::rate_limit::DEFAULT_RATE_WINDOW_SECONDS
        )
        .await,
        window_at_start,
        "invalid sample: the requests crossed a rate-limit window boundary despite \
         the margin, so this run says nothing about the budget (DESIGN_DELTA #176)"
    );
    assert!(
        saw_429,
        "default-tier routes must keep their 100/60s per-IP budget - the machine \
         tier's larger budget is scoped to machine_routes() alone"
    );
    Ok(())
}

/// Status only, for endpoints whose success body is not JSON (`/metrics` is
/// Prometheus text). A `429` body is still JSON and is returned parsed.
async fn status_from(app: &Router, path: &str, ip: IpAddr) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("GET")
        .uri(path)
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(MockConnectInfo(SocketAddr::new(ip, 0)));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = if status == StatusCode::TOO_MANY_REQUESTS {
        serde_json::from_slice(&bytes).unwrap()
    } else {
        Value::Null
    };
    (status, body)
}

/// `/health` and `/metrics` used to sit outside every rate-limit tier, and
/// `/health` fans out a request to every signer per call: an unauthenticated
/// amplifier. A flood from one client must be refused with `429`.
#[sqlx::test]
async fn telemetry_endpoints_return_429_when_flooded_from_one_client(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool).await;
    let app = router(state);
    for (path, ip) in [
        ("/metrics", IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50))),
        ("/health", IpAddr::V4(Ipv4Addr::new(203, 0, 113, 51))),
    ] {
        let mut first_429 = None;
        for attempt in 1..=400 {
            let (status, body) = status_from(&app, path, ip).await;
            if status == StatusCode::TOO_MANY_REQUESTS {
                assert_eq!(body["error_code"], "rate_limited", "{path}: {body:?}");
                first_429 = Some(attempt);
                break;
            }
        }
        assert!(
            first_429.is_some(),
            "{path}: 400 requests from one client and never a 429"
        );
    }
    Ok(())
}

/// A telemetry flood spread across many clients - each under its own per-client
/// limit - must still be shed by a global ceiling, and that ceiling must be
/// telemetry's own: draining it must not spend the budget login depends on.
#[sqlx::test]
async fn telemetry_flood_across_many_clients_is_shed_without_touching_login_budget(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool).await;
    let app = router(state);

    let mut shed = false;
    for i in 0..2000u32 {
        let ip = IpAddr::V4(Ipv4Addr::new(
            10,
            77,
            ((i >> 8) & 0xff) as u8,
            (i & 0xff) as u8,
        ));
        let (status, _) = status_from(&app, "/metrics", ip).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            shed = true;
            break;
        }
    }
    assert!(
        shed,
        "2000 telemetry requests from 2000 distinct clients were never shed by a global ceiling"
    );

    let (status, body) = send_from(
        &app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": "nobody@example.com", "opaque_message1": "AA==" })),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200)),
    )
    .await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "a telemetry flood must not exhaust the budget login uses: {body:?}"
    );
    Ok(())
}
