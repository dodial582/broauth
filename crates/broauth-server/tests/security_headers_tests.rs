//! Response security headers (`docs/BROWSER_E2E.md`'s recorded CSP gap).
//!
//! Every response must carry `X-Content-Type-Options`, `X-Frame-Options` and
//! `Referrer-Policy`, and the browser-facing HTML pages must additionally carry
//! a `Content-Security-Policy` that admits their own inline script (by hash)
//! and `'wasm-unsafe-eval'` while allowing no external origin. These ran red
//! before `crate::security` existed - no header was set anywhere.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::security::inline_script_hash;
use broauth_server::state::AppState;
use http_body_util::BodyExt;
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

async fn get(app: &axum::Router, path: &str) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = app
        .clone()
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).into_owned();
    (status, headers, body)
}

#[sqlx::test]
async fn the_three_static_headers_are_on_every_response(pool: PgPool) -> sqlx::Result<()> {
    let (state, _s) = test_state(pool).await;
    let app = router(state);
    // A JSON API response and the HTML login page alike.
    for path in ["/.well-known/openid-configuration", "/v1/oidc/login/"] {
        let (status, h, _) = get(&app, path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(
            h.get("x-content-type-options").unwrap(),
            "nosniff",
            "{path}"
        );
        assert_eq!(h.get("x-frame-options").unwrap(), "DENY", "{path}");
        assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer", "{path}");
    }
    Ok(())
}

#[sqlx::test]
async fn the_login_page_carries_a_csp_admitting_its_own_script_and_wasm(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _s) = test_state(pool).await;
    let app = router(state);
    let (status, h, body) = get(&app, "/v1/oidc/login/").await;
    assert_eq!(status, StatusCode::OK);
    let csp = h
        .get("content-security-policy")
        .expect("login page must carry a CSP")
        .to_str()
        .unwrap()
        .to_string();

    // WASM compilation, and no external origin.
    assert!(
        csp.contains("'wasm-unsafe-eval'"),
        "CSP must permit WASM: {csp}"
    );
    assert!(csp.contains("default-src 'self'"), "{csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(csp.contains("object-src 'none'"), "{csp}");
    assert!(
        !csp.contains("'unsafe-eval' "),
        "no full unsafe-eval: {csp}"
    );
    // The served page's own inline script must be admitted by its exact hash,
    // re-derived here from the body the server actually sent.
    let hash = inline_script_hash(&body).expect("served login page has an inline module script");
    assert!(
        csp.contains(&hash),
        "CSP must admit the page's own script {hash}: {csp}"
    );
    // script-src must NOT contain 'unsafe-inline' - that would silently negate
    // the hash allowance and let any injected inline script run.
    let script_src = csp
        .split("script-src")
        .nth(1)
        .and_then(|s| s.split(';').next())
        .unwrap();
    assert!(
        !script_src.contains("'unsafe-inline'"),
        "script-src must not allow unsafe-inline: {script_src}"
    );
    Ok(())
}

/// A JSON endpoint is not HTML, so it must not carry the script CSP.
#[sqlx::test]
async fn json_endpoints_do_not_get_the_html_csp(pool: PgPool) -> sqlx::Result<()> {
    let (state, _s) = test_state(pool).await;
    let app = router(state);
    let (_, h, _) = get(&app, "/.well-known/openid-configuration").await;
    assert!(h.get("content-security-policy").is_none());
    Ok(())
}
