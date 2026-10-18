//! Real, database-backed tests proving `routes::cors_layer`'s actual
//! wire behavior against the real `Router` (via `tower::ServiceExt::oneshot`,
//! no mocked layer) - not just that the code compiles. A preflight
//! `OPTIONS` request never reaches any route handler (tower-http's own
//! `Cors::call` returns `Kind::PreflightCall` and never invokes the inner
//! service - confirmed by reading tower-http 0.7.0's source directly), so
//! these tests only need a working `AppState`/`Router`, never a completed
//! OIDC flow.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
use sqlx::PgPool;
use tower::ServiceExt;

mod common;

async fn test_app(pool: PgPool, cors_allowed_origins: Vec<String>) -> Router {
    let (issuer, http_client, _signers) = common::spawn_test_issuer().await;
    router(AppState {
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
        cors_allowed_origins: Arc::new(cors_allowed_origins),
        rate_limits: broauth_server::rate_limit::RateLimitConfig::default(),
    })
}

async fn preflight(
    app: &Router,
    path: &str,
    method: &str,
    origin: &str,
) -> axum::http::Response<Body> {
    let request = Request::builder()
        .method("OPTIONS")
        .uri(path)
        .header(header::ORIGIN, origin)
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, method)
        .body(Body::empty())
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

#[sqlx::test]
async fn preflight_from_an_allowed_origin_gets_matching_cors_headers(
    pool: PgPool,
) -> sqlx::Result<()> {
    let app = test_app(pool, vec!["https://allowed-rp.example".to_string()]).await;
    let response = preflight(&app, "/v1/oidc/token", "POST", "https://allowed-rp.example").await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .expect("allowed origin must get Access-Control-Allow-Origin"),
        "https://allowed-rp.example"
    );
    let allow_methods = response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_METHODS)
        .expect("preflight must advertise allowed methods")
        .to_str()
        .unwrap()
        .to_string();
    assert!(allow_methods.contains("POST"));
    let allow_headers = response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
        .expect("preflight must advertise allowed headers")
        .to_str()
        .unwrap()
        .to_lowercase();
    assert!(
        allow_headers.contains("dpop"),
        "DPoP is this API's own auth header - a real client's preflight for a \
         DPoP-bound request would be rejected by the browser without this, \
         got: {allow_headers}"
    );

    Ok(())
}

#[sqlx::test]
async fn preflight_from_a_disallowed_origin_gets_no_access_control_allow_origin_header(
    pool: PgPool,
) -> sqlx::Result<()> {
    let app = test_app(pool, vec!["https://allowed-rp.example".to_string()]).await;
    let response = preflight(&app, "/v1/oidc/token", "POST", "https://evil.example").await;

    // tower-http never turns a disallowed origin into a 4xx - it just omits
    // Access-Control-Allow-Origin (confirmed via `AllowOrigin::List`'s own
    // `to_future`: `origin.filter(|o| l.contains(o))`), leaving the
    // browser itself to refuse to expose the response to the page's JS.
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );

    Ok(())
}

#[sqlx::test]
async fn empty_allowed_origins_list_means_no_origin_is_ever_allowed(
    pool: PgPool,
) -> sqlx::Result<()> {
    let app = test_app(pool, Vec::new()).await;
    let response = preflight(
        &app,
        "/v1/oidc/userinfo",
        "GET",
        "https://anything-at-all.example",
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "AppState::cors_allowed_origins defaults to empty - this must stay \
         safe-by-default (no cross-origin access), never a wildcard"
    );

    Ok(())
}

#[sqlx::test]
async fn cookie_authenticated_session_routes_never_get_cors_headers_even_for_an_allowed_origin(
    pool: PgPool,
) -> sqlx::Result<()> {
    let app = test_app(pool, vec!["https://allowed-rp.example".to_string()]).await;
    // /v1/oidc/authorize is deliberately outside `cors_layer`'s scope
    // (`routes::session_routes`'s own doc comment) - a real SPA never
    // reaches it via `fetch`, only a top-level navigation, and it is
    // cookie-authenticated, unlike the bearer/DPoP routes CORS covers.
    let response = preflight(
        &app,
        "/v1/oidc/authorize",
        "GET",
        "https://allowed-rp.example",
    )
    .await;

    assert!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "session_routes (authorize, authorize/complete) must never carry \
         CORS headers, even for an origin this deployment trusts elsewhere"
    );

    Ok(())
}

#[sqlx::test]
async fn a_real_non_preflight_request_from_an_allowed_origin_also_gets_the_header(
    pool: PgPool,
) -> sqlx::Result<()> {
    let app = test_app(pool, vec!["https://allowed-rp.example".to_string()]).await;
    let request = Request::builder()
        .method("GET")
        .uri("/.well-known/openid-configuration")
        .header(header::ORIGIN, "https://allowed-rp.example")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .expect("a real (non-preflight) cross-origin GET must also carry the header"),
        "https://allowed-rp.example"
    );

    Ok(())
}
