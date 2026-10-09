//! Input bounds on unauthenticated requests.
//!
//! Every request body was bounded only by axum's per-extractor default of 2 MiB,
//! and `POST /v1/oidc/register` - open, unauthenticated Dynamic Client
//! Registration - stored whatever `redirect_uris` it was sent: any count, any
//! length. With up to `serve::DEFAULT_MAX_CONNECTIONS` (8192) connections that
//! is ~16 GiB of request bodies buffered at once, and each registration a
//! caller can make writes megabytes to `oauth_clients` for good.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use broauth_server::routes::router_without_rate_limits as router;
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

async fn post_raw(app: &Router, path: &str, body: Vec<u8>) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn clients_stored(pool: &PgPool) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM oauth_clients")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test]
async fn a_request_body_over_the_limit_is_refused_before_it_is_parsed(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool.clone()).await;
    let app = router(state);

    // One megabyte: well under axum's old 2 MiB default, far above anything a
    // legitimate request to this API carries (OPAQUE messages are a few
    // hundred bytes; a registration with a handful of redirect URIs, ~1 KiB).
    let body = serde_json::to_vec(&json!({
        "redirect_uris": ["https://rp.example/cb"],
        "client_name": "x".repeat(1024 * 1024),
    }))
    .unwrap();
    let (status, _) = post_raw(&app, "/v1/oidc/register", body).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(clients_stored(&pool).await, 0);
    Ok(())
}

#[sqlx::test]
async fn registration_refuses_an_unbounded_number_of_redirect_uris(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool.clone()).await;
    let app = router(state);

    // ~40 KiB of valid, distinct URIs: small enough for any body limit, and a
    // thousand rows' worth of storage from one unauthenticated call.
    let uris: Vec<String> = (0..1000)
        .map(|i| format!("https://rp.example/callback/{i}"))
        .collect();
    let body = serde_json::to_vec(&json!({ "redirect_uris": uris })).unwrap();
    let (status, body) = post_raw(&app, "/v1/oidc/register", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert_eq!(body["error"], "invalid_redirect_uri");
    assert_eq!(clients_stored(&pool).await, 0);
    Ok(())
}

#[sqlx::test]
async fn registration_refuses_an_oversized_redirect_uri(pool: PgPool) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool.clone()).await;
    let app = router(state);

    let uri = format!("https://rp.example/{}", "a".repeat(8 * 1024));
    let body = serde_json::to_vec(&json!({ "redirect_uris": [uri] })).unwrap();
    let (status, body) = post_raw(&app, "/v1/oidc/register", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert_eq!(body["error"], "invalid_redirect_uri");
    assert_eq!(clients_stored(&pool).await, 0);
    Ok(())
}

/// RFC 6749 §3.1.2: "The endpoint URI MUST NOT include a fragment component."
#[sqlx::test]
async fn registration_refuses_a_redirect_uri_with_a_fragment(pool: PgPool) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool.clone()).await;
    let app = router(state);

    let body =
        serde_json::to_vec(&json!({ "redirect_uris": ["https://rp.example/cb#section"] })).unwrap();
    let (status, body) = post_raw(&app, "/v1/oidc/register", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert_eq!(body["error"], "invalid_redirect_uri");
    assert_eq!(clients_stored(&pool).await, 0);
    Ok(())
}

/// The bounds must not refuse what real clients send.
#[sqlx::test]
async fn an_ordinary_registration_still_succeeds(pool: PgPool) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool.clone()).await;
    let app = router(state);

    let body = serde_json::to_vec(&json!({
        "redirect_uris": [
            "https://rp.example/cb",
            "https://rp.example/cb2",
            "com.example.app:/oauth2redirect",
            "http://127.0.0.1:8765/callback",
        ],
        "client_name": "An ordinary relying party",
    }))
    .unwrap();
    let (status, body) = post_raw(&app, "/v1/oidc/register", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    assert_eq!(clients_stored(&pool).await, 1);
    Ok(())
}
