//! OPAQUE start/finish correlation rows expire.
//!
//! `register/start` and `login/start` are unauthenticated and each leave a row
//! behind (`registration_flow_correlation`, `login_flow_correlation`) that only
//! the matching `finish` removed. A flow abandoned after `start` therefore
//! stayed finishable forever, and stayed in the table forever. These tests pin
//! the time limit: a flow older than `FLOW_CORRELATION_TTL_SECONDS` is refused
//! exactly like an unknown one. Each test first finishes a fresh flow, so a
//! refusal cannot come from some unrelated breakage.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{client_register_finish, client_register_start};
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
use broauth_token::create_dpop_proof;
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

/// `login/start`, returning `(login_id, client state)` without finishing.
async fn login_start(
    app: &Router,
    email: &str,
    password: &[u8],
) -> (String, broauth_opaque::ClientLoginState, Vec<u8>) {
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
    let msg2 = URL_SAFE_NO_PAD
        .decode(body["opaque_message2"].as_str().unwrap())
        .unwrap();
    (
        body["login_id"].as_str().unwrap().to_string(),
        client_state,
        msg2,
    )
}

async fn login_finish(
    app: &Router,
    login_id: &str,
    client_state: broauth_opaque::ClientLoginState,
    password: &[u8],
    msg2: &[u8],
) -> (StatusCode, Value) {
    let mut rng = rand::rngs::OsRng;
    let (msg3, _session_key, _export_key) =
        broauth_opaque::client_login_finish(&mut rng, client_state, password, msg2).unwrap();
    let proof = create_dpop_proof(
        &random_signing_key(),
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    send(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(&msg3) })),
        Some(&proof),
    )
    .await
}

#[sqlx::test]
async fn a_login_flow_older_than_its_ttl_cannot_be_finished(pool: PgPool) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool.clone()).await;
    let app = router(state);
    let email = "stale-login@example.com";
    let password = b"correct horse battery staple";
    register_user(&app, email, password).await;

    // Control: a fresh flow finishes.
    let (login_id, client_state, msg2) = login_start(&app, email, password).await;
    let (status, body) = login_finish(&app, &login_id, client_state, password, &msg2).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a fresh login flow must finish: {body:?}"
    );

    // The same user, correct password, but the flow was started an hour ago.
    let (login_id, client_state, msg2) = login_start(&app, email, password).await;
    sqlx::query(
        "UPDATE login_flow_correlation SET created_at = now() - interval '1 hour' WHERE id = $1",
    )
    .bind(login_id.parse::<uuid::Uuid>().unwrap())
    .execute(&pool)
    .await?;
    let (status, body) = login_finish(&app, &login_id, client_state, password, &msg2).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a login flow past its time limit must be refused like an unknown one: {body:?}"
    );
    Ok(())
}

#[sqlx::test]
async fn a_registration_flow_older_than_its_ttl_cannot_be_finished(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool.clone()).await;
    let app = router(state);
    let password = b"correct horse battery staple";

    // Control: a fresh registration finishes.
    register_user(&app, "fresh-registration@example.com", password).await;

    let email = "stale-registration@example.com";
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
    sqlx::query(
        "UPDATE registration_flow_correlation SET created_at = now() - interval '1 hour' \
         WHERE id = $1",
    )
    .bind(registration_id.parse::<uuid::Uuid>().unwrap())
    .execute(&pool)
    .await?;

    let (msg3, _export_key) =
        client_register_finish(&mut rng, client_state, password, &msg2).unwrap();
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/register/finish",
        Some(json!({
            "registration_id": registration_id,
            "opaque_message3": b64(&msg3),
            "device_pk": b64(&random_signing_key().verifying_key().to_bytes()),
            "claims": {"role": "user"},
        })),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a registration flow past its time limit must be refused like an unknown one: {body:?}"
    );
    let created: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(&pool)
        .await?;
    assert_eq!(created, 0, "no account may be created from an expired flow");
    Ok(())
}
