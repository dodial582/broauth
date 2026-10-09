//! Release blocker B2: `GET /health` and `GET /metrics` are reachable on
//! the real, rate-limit-free router (same discipline every other test
//! file here uses) and `/health` actually reflects real signer topology
//! state, not just "the route exists" - a passing `cargo test` here also
//! confirms `routes::observability_routes()` is merged into the router at
//! all, which was this exact blocker's original defect (declared and
//! documented, never actually merged).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use broauth_server::metrics;
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;

mod common;

async fn get(app: &Router, path: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, body)
}

fn test_app_state(
    pool: PgPool,
    issuer: broauth_server::config::IssuerConfig,
    http_client: reqwest::Client,
) -> AppState {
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
    }
}

#[sqlx::test]
async fn health_is_200_when_database_and_every_signer_are_reachable(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (issuer, http_client, _signers) = common::spawn_test_issuer().await;
    let state = test_app_state(pool, issuer, http_client);
    let app = router(state);

    let (status, body) = get(&app, "/health").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "healthy");
    Ok(())
}

#[sqlx::test]
async fn health_is_503_with_reason_when_one_signer_is_unreachable(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (mut issuer, http_client, _signers) =
        common::spawn_issuer_with(common::MAX_SIGNERS, common::MIN_SIGNERS).await;
    // Point one real, configured signer at a port nothing on this host
    // binds to (a low, unprivileged-reserved port refuses the connection
    // immediately rather than timing out) - simulates that signer process
    // being down without touching the other two, still-real, still-honest
    // signers `_signers` keeps alive.
    issuer.signers[0].base_url = "http://127.0.0.1:1".to_string();
    let state = test_app_state(pool, issuer, http_client);
    let app = router(state);

    let (status, body) = get(&app, "/health").await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["status"], "unhealthy");
    let reason = body["reason"].as_str().expect("reason field present");
    assert!(
        reason.contains("unreachable"),
        "reason should name the unreachable signer, got: {reason}"
    );
    Ok(())
}

#[sqlx::test]
async fn metrics_is_200_prometheus_text_and_includes_every_documented_metric(
    pool: PgPool,
) -> sqlx::Result<()> {
    // `prometheus`'s vec/counter/histogram families only appear in
    // `Registry::gather()` once actually touched at least once in this
    // process's lifetime (the `LazyLock` registering them is otherwise
    // never evaluated) - this test's job is proving `/metrics` correctly
    // encodes whatever the registry holds, which every other test file's
    // real call sites (`login.rs`, `dpop.rs`, `rate_limit.rs`,
    // `credential.rs`) already prove get touched for real; touch each one
    // directly here so this test doesn't depend on test execution order
    // across separate files/processes for something it isn't actually
    // trying to verify.
    metrics::AUTH_ATTEMPTS_TOTAL
        .with_label_values(&["success"])
        .inc();
    metrics::DPOP_REPLAY_REJECTED_TOTAL.inc();
    metrics::SIGNER_LATENCY_SECONDS.observe(0.001);
    metrics::RATE_LIMIT_REJECTED_TOTAL
        .with_label_values(&["login"])
        .inc();

    let (issuer, http_client, _signers) = common::spawn_test_issuer().await;
    let state = test_app_state(pool, issuer, http_client);
    let app = router(state);

    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .expect("content-type header present")
        .to_str()
        .unwrap()
        .to_string();
    assert!(content_type.contains("text/plain"));

    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    for metric in [
        "auth_attempts_total",
        "dpop_replay_rejected_total",
        "signer_latency_seconds",
        "rate_limit_rejected_total",
        "active_sessions_total",
    ] {
        assert!(
            text.contains(metric),
            "expected /metrics output to mention {metric}, got:\n{text}"
        );
    }
    Ok(())
}
