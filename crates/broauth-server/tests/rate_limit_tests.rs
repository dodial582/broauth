//! Real, database-backed integration tests proving the per-route-group
//! rate limiting (`docs/NEXT_PHASE_PLAN.md`'s rate-limiting gap,
//! `src/rate_limit.rs`) actually returns `429 Too Many Requests` at the
//! defined threshold - against the *real*, rate-limited
//! `broauth_server::routes::router`, unlike every other test file in this
//! crate (which deliberately uses `router_without_rate_limits` to test
//! unrelated logic without being confounded by this same-numbered budget
//! - see that function's own doc comment).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_server::rate_limit::LOGIN_RATE_LIMIT;
use broauth_server::routes::router;
use broauth_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

mod common;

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
        },
        signers,
    )
}

async fn send(app: &Router, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let builder = Request::builder().method(method).uri(path);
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

/// The core requirement under test: exactly `LOGIN_RATE_LIMIT` requests
/// to a login-group endpoint go through (whatever their own status code
/// - the rate limiter sits *outside* request validation entirely, so a
/// deliberately minimal/garbage body still consumes budget, proving the
/// limiter itself, not the handler behind it), and the very next one is
/// rejected with a real `429`.
#[sqlx::test]
async fn login_start_returns_429_after_exceeding_the_rate_limit(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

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
    let app = router(state);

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
    let app = router(state);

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
