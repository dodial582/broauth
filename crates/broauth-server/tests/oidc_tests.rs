//! Real, database-backed integration tests for the OIDC provider surface
//! (Phase 3): `/v1/oidc/authorize`, `/v1/oidc/token`, `/v1/oidc/userinfo`.
//! Same standard as `tests/api_tests.rs`: the actual `Router` via
//! `tower::ServiceExt::oneshot`, a real migrated Postgres database via
//! `#[sqlx::test]`, no mocks. `/v1/oidc/authorize`'s browser-session cookie
//! is seeded directly via `BrowserSessionRepository` in these tests, since
//! the interactive login page that would normally set it is Phase 4's
//! deliverable, not this one's - Phase 3 tests its own protocol machinery
//! in isolation, per the plan.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{
    client_login_finish, client_login_start, client_register_finish, client_register_start,
};
use broauth_server::repository::{
    BrowserSessionRepository, OAuthClientRepository, SessionRepository, UserRepository,
};
use broauth_server::routes::oidc::BROWSER_SESSION_COOKIE;
// Rate-limit-free: this file tests the OIDC provider surface, not rate
// limiting itself (see `tests/rate_limit_tests.rs` for that; the real,
// rate-limited `router` is used only there).
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
use broauth_token::{create_dpop_proof, create_dpop_proof_with_ath};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use rand_core::RngCore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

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

/// Protected resources registered for introspection in every test app here
/// (RFC 7662 §4). Secrets are test-only.
const RS_A_SECRET: &str = "rs-a-test-secret-0123456789abcdef0123456789abcdef";
const RS_B_SECRET: &str = "rs-b-test-secret-fedcba9876543210fedcba9876543210";

fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn test_resource_servers() -> broauth_server::resource_servers::ResourceServerRegistry {
    broauth_server::resource_servers::ResourceServerRegistry::from_json(&format!(
        r#"[{{"resource":"{API_A}","secret_sha256":"{}"}},{{"resource":"{API_B}","secret_sha256":"{}"}}]"#,
        sha256_hex(RS_A_SECRET),
        sha256_hex(RS_B_SECRET),
    ))
    .unwrap()
}

/// `Authorization: Basic ...` for a protected resource (RFC 6749 §2.3.1).
fn basic_auth(id: &str, secret: &str) -> String {
    let enc = |v: &str| url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", enc(id), enc(secret)))
    )
}

/// Introspects `token` authenticated as resource server `rs` (`API_A` or
/// `API_B`), with optional extra form fields.
async fn introspect_as(
    app: &Router,
    rs: &str,
    token: &str,
    extra: &[(&str, &str)],
) -> (StatusCode, Value) {
    let secret = if rs == API_A {
        RS_A_SECRET
    } else {
        RS_B_SECRET
    };
    let mut form = vec![("token", token)];
    form.extend_from_slice(extra);
    let auth = basic_auth(rs, secret);
    send_form(
        app,
        "/v1/oidc/introspect",
        &form,
        &[("authorization", &auth)],
    )
    .await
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
            resource_servers: Arc::new(test_resource_servers()),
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

async fn register_user(app: &Router, email: &str, password: &[u8]) -> String {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_register_start(&mut rng, password).unwrap();
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/register/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        &[],
    )
    .await
    .0;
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
        &[],
    )
    .await
    .0;
    assert_eq!(status, StatusCode::CREATED, "register/finish: {body:?}");
    body["user_id"].as_str().unwrap().to_string()
}

/// Sends a JSON request (or a bodyless one if `body` is `None`) with extra
/// headers, returning `((status, json_body), location_header)`.
async fn send(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    extra_headers: &[(&str, &str)],
) -> ((StatusCode, Value), Option<String>) {
    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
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
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json_body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    ((status, json_body), location)
}

async fn send_form(
    app: &Router,
    path: &str,
    form: &[(&str, &str)],
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let body = form
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencoding_lite(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/x-www-form-urlencoded");
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
    let request = builder.body(Body::from(body)).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json_body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json_body)
}

/// Minimal percent-encoding sufficient for the fixed set of test-controlled
/// values sent here (base64url strings, redirect URLs, plain identifiers) -
/// not a general-purpose encoder.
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

fn pkce_pair() -> (String, String) {
    let verifier = b64(&{
        let mut bytes = [0u8; 48];
        rand_core::OsRng.fill_bytes(&mut bytes);
        bytes
    });
    let challenge = b64(&Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

async fn seed_client(app_state: &AppState, client_id: &str, redirect_uri: &str) {
    OAuthClientRepository::new(&app_state.pool)
        .create(client_id, None, &[redirect_uri.to_string()])
        .await
        .unwrap();
}

async fn seed_browser_session(app_state: &AppState, user_id: Uuid) -> Uuid {
    BrowserSessionRepository::new(&app_state.pool)
        .create(user_id, Utc::now() + chrono::Duration::minutes(10))
        .await
        .unwrap()
}

/// Runs a full, honest login (not a direct-DB-seeded shortcut) and returns
/// `(session_id, dpop_key)` - the actual mechanism the login page's own
/// wasm-driven flow will use.
async fn login_user(app: &Router, email: &str, password: &[u8]) -> (String, SigningKey) {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_login_start(&mut rng, password).unwrap();
    let ((status, body), _) = send(
        app,
        "POST",
        "/v1/auth/login/start",
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login/start: {body:?}");
    let login_id = body["login_id"].as_str().unwrap().to_string();
    let msg2 = unb64(body["opaque_message2"].as_str().unwrap());

    let (msg3, _session_key, _export_key) =
        client_login_finish(&mut rng, client_state, password, &msg2).unwrap();

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    let ((status, body), _) = send(
        app,
        "POST",
        "/v1/auth/login/finish",
        Some(json!({ "login_id": login_id, "opaque_message3": b64(&msg3) })),
        &[("DPoP", &proof)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login/finish: {body:?}");
    (body["session_id"].as_str().unwrap().to_string(), dpop_key)
}

/// The real, full path: a real login (not a DB-seeded browser session)
/// followed by `authorize_complete` (the endpoint the Phase 4 login page's
/// `fetch()` call hits), which sets the cookie `authorize` then reads,
/// exactly as an actual browser round trip through the login page would.
#[sqlx::test]
async fn oidc_authorize_complete_sets_cookie_and_completes_the_flow(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());

    let email = "oidc-complete-user@example.com";
    let password = b"yet another real oidc password";
    register_user(&app, email, password).await;
    seed_client(&state, "test-client", "https://rp.example.com/callback").await;

    let (session_id, dpop_key) = login_user(&app, email, password).await;

    let (verifier, challenge) = pkce_pair();
    let complete_path = format!(
        "/v1/oidc/authorize/complete?response_type=code&client_id=test-client&redirect_uri={}&scope=openid&state=abc&code_challenge={}&code_challenge_method=S256",
        urlencoding_lite("https://rp.example.com/callback"),
        challenge,
    );
    let complete_proof = create_dpop_proof_with_ath(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/oidc/authorize/complete",
        &session_id,
    );
    let request = Request::builder()
        .method("POST")
        .uri(&complete_path)
        .header("DPoP", &complete_proof)
        .header("Authorization", format!("DPoP {session_id}"))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert!(
        response.status().is_redirection(),
        "authorize/complete: {}",
        response.status()
    );
    let set_cookie = response
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("authorize/complete must set a cookie")
        .to_string();
    let authorize_redirect = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();
    assert!(authorize_redirect.starts_with("/v1/oidc/authorize?"));
    assert!(set_cookie.contains(BROWSER_SESSION_COOKIE));
    assert!(set_cookie.to_lowercase().contains("httponly"));

    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let ((status, _), location) = send(
        &app,
        "GET",
        &authorize_redirect,
        None,
        &[("cookie", &cookie_pair)],
    )
    .await;
    assert!(status.is_redirection());
    let location = location.expect("authorize must redirect to the RP with a code");
    assert!(location.starts_with("https://rp.example.com/callback"));

    let code = url::Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .unwrap();

    // A fresh, separate key for the token endpoint - RFC 9449 (confirmed by
    // direct reading, docs/DESIGN_DELTA.md item 34) does not require this
    // to be the same key as the browser login step used, and reusing it
    // here would collide with the unique-while-active index on
    // `sessions.dpop_jkt` (the same key is already bound to the native
    // login session created above).
    let rp_dpop_key = random_signing_key();
    let token_proof = create_dpop_proof(&rp_dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://rp.example.com/callback"),
            ("client_id", "test-client"),
            ("code_verifier", verifier.as_str()),
        ],
        &[("DPoP", &token_proof)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token: {body:?}");
    assert_eq!(body["token_type"], "DPoP");

    Ok(())
}

#[sqlx::test]
async fn oidc_authorization_code_flow_with_pkce_succeeds(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());

    let email = "oidc-user@example.com";
    let password = b"a real oidc password";
    let user_id_str = register_user(&app, email, password).await;
    let user_id: Uuid = user_id_str.parse().unwrap();

    seed_client(&state, "test-client", "https://rp.example.com/callback").await;
    let browser_session_id = seed_browser_session(&state, user_id).await;
    let cookie = format!("{BROWSER_SESSION_COOKIE}={browser_session_id}");

    let (verifier, challenge) = pkce_pair();
    let authorize_path = format!(
        "/v1/oidc/authorize?response_type=code&client_id=test-client&redirect_uri={}&scope=openid&state=xyz&code_challenge={}&code_challenge_method=S256",
        urlencoding_lite("https://rp.example.com/callback"),
        challenge,
    );

    let ((status, _), location) =
        send(&app, "GET", &authorize_path, None, &[("cookie", &cookie)]).await;
    assert!(status.is_redirection(), "expected a redirect, got {status}");
    let location = location.expect("authorize must set a Location header");
    assert!(location.starts_with("https://rp.example.com/callback"));
    assert!(location.contains("state=xyz"));

    let code = url::Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .expect("redirect must include a code");

    let dpop_key = random_signing_key();
    let token_proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", "https://rp.example.com/callback"),
            ("client_id", "test-client"),
            ("code_verifier", &verifier),
        ],
        &[("DPoP", &token_proof)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token endpoint: {body:?}");
    assert_eq!(body["token_type"], "DPoP");
    let access_token = body["access_token"].as_str().unwrap().to_string();
    assert!(body["id_token"].as_str().is_some());

    let userinfo_proof = create_dpop_proof_with_ath(
        &dpop_key,
        "GET",
        "https://broauth.test/v1/oidc/userinfo",
        &access_token,
    );
    let ((status, body), _) = send(
        &app,
        "GET",
        "/v1/oidc/userinfo",
        None,
        &[
            ("DPoP", &userinfo_proof),
            ("Authorization", &format!("DPoP {access_token}")),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "userinfo: {body:?}");
    assert_eq!(body["sub"], user_id_str);
    assert_eq!(body["email"], email);

    Ok(())
}

#[sqlx::test]
async fn authorize_rejects_mismatched_redirect_uri(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    seed_client(&state, "test-client", "https://rp.example.com/callback").await;

    let (_verifier, challenge) = pkce_pair();
    let path = format!(
        "/v1/oidc/authorize?response_type=code&client_id=test-client&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
        urlencoding_lite("https://attacker.example.com/callback"),
        challenge,
    );
    let ((status, body), _) = send(&app, "GET", &path, None, &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_client");

    Ok(())
}

#[sqlx::test]
async fn authorize_rejects_unregistered_client(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (_verifier, challenge) = pkce_pair();
    let path = format!(
        "/v1/oidc/authorize?response_type=code&client_id=no-such-client&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
        urlencoding_lite("https://rp.example.com/callback"),
        challenge,
    );
    let ((status, body), _) = send(&app, "GET", &path, None, &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_client");

    Ok(())
}

#[sqlx::test]
async fn authorize_redirects_to_login_when_no_session(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    seed_client(&state, "test-client", "https://rp.example.com/callback").await;

    let (_verifier, challenge) = pkce_pair();
    let path = format!(
        "/v1/oidc/authorize?response_type=code&client_id=test-client&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
        urlencoding_lite("https://rp.example.com/callback"),
        challenge,
    );
    let ((status, _), location) = send(&app, "GET", &path, None, &[]).await;
    assert!(status.is_redirection());
    assert!(location.unwrap().starts_with("/v1/oidc/login?"));

    Ok(())
}

async fn setup_valid_code(app: &Router, state: &AppState) -> (String, String, Uuid) {
    let email = "oidc-code-user@example.com";
    let password = b"another real oidc password";
    let user_id: Uuid = register_user(app, email, password).await.parse().unwrap();
    seed_client(state, "test-client", "https://rp.example.com/callback").await;
    let browser_session_id = seed_browser_session(state, user_id).await;
    let cookie = format!("{BROWSER_SESSION_COOKIE}={browser_session_id}");

    let (verifier, challenge) = pkce_pair();
    let authorize_path = format!(
        "/v1/oidc/authorize?response_type=code&client_id=test-client&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
        urlencoding_lite("https://rp.example.com/callback"),
        challenge,
    );
    let ((_, _), location) = send(app, "GET", &authorize_path, None, &[("cookie", &cookie)]).await;
    let code = url::Url::parse(&location.unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .unwrap();
    (code, verifier, user_id)
}

#[sqlx::test]
async fn token_rejects_reused_authorization_code(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    let (code, verifier, _user_id) = setup_valid_code(&app, &state).await;

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", "https://rp.example.com/callback"),
        ("client_id", "test-client"),
        ("code_verifier", verifier.as_str()),
    ];

    let (status_first, _) = send_form(&app, "/v1/oidc/token", &form, &[("DPoP", &proof)]).await;
    assert_eq!(status_first, StatusCode::OK);

    let proof2 = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status_second, body_second) =
        send_form(&app, "/v1/oidc/token", &form, &[("DPoP", &proof2)]).await;
    assert_eq!(status_second, StatusCode::BAD_REQUEST);
    assert_eq!(body_second["error"], "invalid_grant");

    Ok(())
}

#[sqlx::test]
async fn token_rejects_wrong_code_verifier(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    let (code, _verifier, _user_id) = setup_valid_code(&app, &state).await;

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://rp.example.com/callback"),
            ("client_id", "test-client"),
            (
                "code_verifier",
                "the-wrong-verifier-entirely-0000000000000000",
            ),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_grant");

    Ok(())
}

/// Item 7 (refresh tokens, RFC 6749 §6 / RFC 9449 §5) tests. Each redeems
/// a real authorization code through the real router to get a genuine
/// refresh token, not a hand-crafted one - the same standard every other
/// test in this file already holds itself to.
#[sqlx::test]
async fn token_response_includes_a_refresh_token_that_redeems_a_new_access_token(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    let (code, verifier, user_id) = setup_valid_code(&app, &state).await;

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://rp.example.com/callback"),
            ("client_id", "test-client"),
            ("code_verifier", verifier.as_str()),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token endpoint: {body:?}");
    let refresh_token = body["refresh_token"]
        .as_str()
        .expect("authorization_code grant must return a refresh_token")
        .to_string();
    let first_access_token = body["access_token"].as_str().unwrap().to_string();

    // Redeem it - same DPoP key, per RFC 9449 §5's own MUST.
    let refresh_proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", "test-client"),
        ],
        &[("DPoP", &refresh_proof)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "refresh grant: {body:?}");
    assert_eq!(body["token_type"], "DPoP");
    assert!(body["id_token"].as_str().is_some());
    assert!(
        body.get("refresh_token").is_none(),
        "this build does not rotate refresh tokens - the response must not \
         include a new one, got: {body:?}"
    );
    let new_access_token = body["access_token"].as_str().unwrap().to_string();
    assert_ne!(
        new_access_token, first_access_token,
        "a refresh must mint a genuinely new access token"
    );

    // The new access token actually works.
    let userinfo_proof = create_dpop_proof_with_ath(
        &dpop_key,
        "GET",
        "https://broauth.test/v1/oidc/userinfo",
        &new_access_token,
    );
    let ((status, body), _) = send(
        &app,
        "GET",
        "/v1/oidc/userinfo",
        None,
        &[
            ("DPoP", &userinfo_proof),
            ("Authorization", &format!("DPoP {new_access_token}")),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "userinfo with refreshed token: {body:?}"
    );
    assert_eq!(body["sub"], user_id.to_string());

    Ok(())
}

/// The real "typical client" path `SessionRepository::revoke_by_dpop_jkt`'s
/// own doc comment names as "most of the time": a device that persists one
/// long-lived DPoP key refreshes more than once. Proves the
/// revoke-then-insert fix generalizes past a single cycle, that the one
/// refresh token stays valid across repeated legitimate use (no-rotation is
/// intentional, per RFC 9700 §2.2.2 - see the DESIGN_DELTA entry for this
/// item), and that a different key is still rejected after all that
/// legitimate reuse.
#[sqlx::test]
async fn refresh_token_grant_succeeds_on_a_second_sequential_refresh_with_the_same_persisted_key(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    let (code, verifier, user_id) = setup_valid_code(&app, &state).await;

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://rp.example.com/callback"),
            ("client_id", "test-client"),
            ("code_verifier", verifier.as_str()),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token endpoint: {body:?}");
    let refresh_token = body["refresh_token"].as_str().unwrap().to_string();
    let first_access_token = body["access_token"].as_str().unwrap().to_string();

    // First refresh - same persisted key.
    let refresh_proof_1 =
        create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", "test-client"),
        ],
        &[("DPoP", &refresh_proof_1)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "first refresh: {body:?}");
    let second_access_token = body["access_token"].as_str().unwrap().to_string();
    assert_ne!(second_access_token, first_access_token);

    // Second, SEQUENTIAL refresh - same persisted key again. This is the
    // real regression: the revoke-then-insert fix must not behave any
    // differently the second time a session already exists for this jkt.
    let refresh_proof_2 =
        create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", "test-client"),
        ],
        &[("DPoP", &refresh_proof_2)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "second sequential refresh: {body:?}"
    );
    let third_access_token = body["access_token"].as_str().unwrap().to_string();
    assert_ne!(
        third_access_token, second_access_token,
        "a second refresh must mint a genuinely new access token too"
    );
    assert!(
        body.get("refresh_token").is_none(),
        "no-rotation build: refresh grant response must never include a new refresh_token"
    );

    // The same original refresh token is what redeemed both times - proves
    // it stays valid across repeated legitimate use, not single-use.
    let userinfo_proof = create_dpop_proof_with_ath(
        &dpop_key,
        "GET",
        "https://broauth.test/v1/oidc/userinfo",
        &third_access_token,
    );
    let ((status, body), _) = send(
        &app,
        "GET",
        "/v1/oidc/userinfo",
        None,
        &[
            ("DPoP", &userinfo_proof),
            ("Authorization", &format!("DPoP {third_access_token}")),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "userinfo with twice-refreshed token: {body:?}"
    );
    assert_eq!(body["sub"], user_id.to_string());

    // A DIFFERENT key must still be rejected after all this legitimate
    // reuse - the sender-constraint that makes no-rotation RFC-legal isn't
    // weakened by how many times the real key has refreshed already.
    let attacker_key = random_signing_key();
    let attacker_proof =
        create_dpop_proof(&attacker_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", "test-client"),
        ],
        &[("DPoP", &attacker_proof)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "different key: {body:?}");
    assert_eq!(body["error"], "invalid_grant");

    Ok(())
}

/// Live-reproduced against a real deployment (docs/DESIGN_DELTA.md, this
/// item), not a theoretical worry: `revoke_by_dpop_jkt` followed by
/// `create` as two separate statements let genuinely concurrent refreshes
/// of the *same* persisted key (a client's own retry-on-timeout, or a
/// foreground and background refresh racing) collide on
/// `idx_sessions_dpop_jkt`'s partial unique index at insert time - the
/// loser of the race got a raw `500`, not a clean OAuth error. Fired 8
/// truly concurrent refresh requests (a `tokio::task::JoinSet`, not a
/// sequential loop - the whole point is genuine interleaving, not N calls
/// that happen not to overlap) at one still-valid refresh token from one
/// persisted key. Every one must now come back `200` (the fix retries
/// through the collision rather than surfacing it), and the DB must be
/// left with exactly one active session for that key afterward - the
/// one-active-session invariant was never actually the thing broken here
/// (confirmed live: it held even before this fix), but a legitimate
/// concurrent caller getting an opaque `server_error` instead of a token
/// is a real defect on its own.
#[sqlx::test]
async fn refresh_token_grant_survives_truly_concurrent_refreshes_of_the_same_persisted_key(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    let (code, verifier, _user_id) = setup_valid_code(&app, &state).await;

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://rp.example.com/callback"),
            ("client_id", "test-client"),
            ("code_verifier", verifier.as_str()),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token endpoint: {body:?}");
    let refresh_token = body["refresh_token"].as_str().unwrap().to_string();

    const N: usize = 8;
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..N {
        let app = app.clone();
        let dpop_key = dpop_key.clone();
        let refresh_token = refresh_token.clone();
        set.spawn(async move {
            let proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
            send_form(
                &app,
                "/v1/oidc/token",
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refresh_token.as_str()),
                    ("client_id", "test-client"),
                ],
                &[("DPoP", &proof)],
            )
            .await
        });
    }
    let results = set.join_all().await;

    let failures: Vec<_> = results
        .iter()
        .filter(|(status, _)| *status != StatusCode::OK)
        .collect();
    assert!(
        failures.is_empty(),
        "every concurrent refresh of the same persisted key must succeed, got: {failures:?}"
    );

    let active = SessionRepository::new(&state.pool)
        .count_active()
        .await
        .unwrap();
    assert_eq!(
        active, 1,
        "exactly one active session must remain for this user after the race"
    );

    Ok(())
}

#[sqlx::test]
async fn refresh_token_grant_rejects_a_different_dpop_key_than_the_one_it_was_issued_to(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    let (code, verifier, _user_id) = setup_valid_code(&app, &state).await;

    let issuing_key = random_signing_key();
    let proof = create_dpop_proof(&issuing_key, "POST", "https://broauth.test/v1/oidc/token");
    let (_, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://rp.example.com/callback"),
            ("client_id", "test-client"),
            ("code_verifier", verifier.as_str()),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    let refresh_token = body["refresh_token"].as_str().unwrap().to_string();

    // A genuinely different key - not the one this refresh token is bound to.
    let attacker_key = random_signing_key();
    let refresh_proof =
        create_dpop_proof(&attacker_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", "test-client"),
        ],
        &[("DPoP", &refresh_proof)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_grant");

    Ok(())
}

#[sqlx::test]
async fn refresh_token_grant_rejects_a_mismatched_client_id(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    seed_client(&state, "other-client", "https://other.example.com/cb").await;
    let (code, verifier, _user_id) = setup_valid_code(&app, &state).await;

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (_, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://rp.example.com/callback"),
            ("client_id", "test-client"),
            ("code_verifier", verifier.as_str()),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    let refresh_token = body["refresh_token"].as_str().unwrap().to_string();

    let refresh_proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", "other-client"),
        ],
        &[("DPoP", &refresh_proof)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_grant");

    Ok(())
}

#[sqlx::test]
async fn refresh_token_grant_rejects_a_malformed_token_value(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    seed_client(&state, "test-client", "https://rp.example.com/callback").await;

    let dpop_key = random_signing_key();
    let refresh_proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", "not-a-uuid-at-all"),
            ("client_id", "test-client"),
        ],
        &[("DPoP", &refresh_proof)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_grant");

    Ok(())
}

#[sqlx::test]
async fn disabling_the_account_revokes_its_refresh_token_too(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    let (code, verifier, user_id) = setup_valid_code(&app, &state).await;

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (_, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://rp.example.com/callback"),
            ("client_id", "test-client"),
            ("code_verifier", verifier.as_str()),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    let refresh_token = body["refresh_token"].as_str().unwrap().to_string();

    UserRepository::new(&state.pool)
        .set_account_status(user_id, "disabled")
        .await
        .unwrap();

    let refresh_proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", "test-client"),
        ],
        &[("DPoP", &refresh_proof)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"], "invalid_grant",
        "a disabled account's still-live refresh token must not mint a fresh access token"
    );

    Ok(())
}

/// RFC 7591 Dynamic Client Registration tests (docs/DESIGN_DELTA.md items
/// 49-54). `register_client` returns no `client_secret` for the default,
/// unspecified `token_endpoint_auth_method` ("none" here, not the spec's
/// own "client_secret_basic" default - see item 50 for why).
#[sqlx::test]
async fn register_client_succeeds_and_is_usable_in_the_full_authorize_to_token_flow(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());

    let email = "dcr-user@example.com";
    let password = b"a real dcr test password";
    let user_id: Uuid = register_user(&app, email, password).await.parse().unwrap();

    let ((status, body), _) = send(
        &app,
        "POST",
        "/v1/oidc/register",
        Some(json!({
            "redirect_uris": ["https://dcr-rp.example.com/callback"],
            "client_name": "Dynamically Registered Test Client",
        })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register: {body:?}");
    assert!(body["client_id"].as_str().is_some());
    // token_endpoint_auth_method defaulted to "none" - a public client, so
    // no secret is issued (RFC 7591: "does not have a client secret").
    assert!(body["client_secret"].is_null());
    assert_eq!(body["token_endpoint_auth_method"], "none");
    assert_eq!(body["grant_types"], json!(["authorization_code"]));
    assert_eq!(body["response_types"], json!(["code"]));
    let client_id = body["client_id"].as_str().unwrap().to_string();

    // Use the dynamically-registered client_id in the real, full
    // authorize -> token -> userinfo flow - not a DB-seeded shortcut.
    let browser_session_id = seed_browser_session(&state, user_id).await;
    let cookie = format!("{BROWSER_SESSION_COOKIE}={browser_session_id}");
    let (verifier, challenge) = pkce_pair();
    let authorize_path = format!(
        "/v1/oidc/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
        client_id,
        urlencoding_lite("https://dcr-rp.example.com/callback"),
        challenge,
    );
    let ((status, _), location) =
        send(&app, "GET", &authorize_path, None, &[("cookie", &cookie)]).await;
    assert!(status.is_redirection(), "authorize: {status}");
    let location = location.unwrap();
    assert!(location.starts_with("https://dcr-rp.example.com/callback"));
    let code = url::Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .unwrap();

    let dpop_key = random_signing_key();
    let token_proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://dcr-rp.example.com/callback"),
            ("client_id", client_id.as_str()),
            ("code_verifier", verifier.as_str()),
        ],
        &[("DPoP", &token_proof)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token: {body:?}");
    assert_eq!(body["token_type"], "DPoP");
    assert!(body["id_token"].as_str().is_some());

    Ok(())
}

#[sqlx::test]
async fn register_client_rejects_a_redirect_uri_already_claimed_by_another_client(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let ((status, body), _) = send(
        &app,
        "POST",
        "/v1/oidc/register",
        Some(json!({ "redirect_uris": ["https://shared-rp.example.com/callback"] })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "first registration: {body:?}");

    // A second, entirely different client attempting to claim the exact
    // same redirect_uri - the real attack this constraint exists to
    // prevent (docs/DESIGN_DELTA.md item 53), not just a literal-string
    // coincidence.
    let ((status, body), _) = send(
        &app,
        "POST",
        "/v1/oidc/register",
        Some(json!({ "redirect_uris": ["https://shared-rp.example.com/callback"] })),
        &[],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "second registration: {body:?}"
    );
    assert_eq!(body["error"], "invalid_redirect_uri");

    Ok(())
}

#[sqlx::test]
async fn register_client_rejects_empty_redirect_uris(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let ((status, body), _) = send(
        &app,
        "POST",
        "/v1/oidc/register",
        Some(json!({ "redirect_uris": [] })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_redirect_uri");

    Ok(())
}

#[sqlx::test]
async fn register_confidential_client_issues_a_secret_usable_at_the_token_endpoint(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());

    let email = "dcr-confidential-user@example.com";
    let password = b"a real confidential dcr password";
    let user_id: Uuid = register_user(&app, email, password).await.parse().unwrap();

    let ((status, body), _) = send(
        &app,
        "POST",
        "/v1/oidc/register",
        Some(json!({
            "redirect_uris": ["https://confidential-rp.example.com/callback"],
            "token_endpoint_auth_method": "client_secret_post",
        })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register: {body:?}");
    let client_id = body["client_id"].as_str().unwrap().to_string();
    let client_secret = body["client_secret"]
        .as_str()
        .expect("a confidential client must receive a client_secret")
        .to_string();
    assert_eq!(body["client_secret_expires_at"], 0);

    let browser_session_id = seed_browser_session(&state, user_id).await;
    let cookie = format!("{BROWSER_SESSION_COOKIE}={browser_session_id}");
    let (verifier, challenge) = pkce_pair();
    let authorize_path = format!(
        "/v1/oidc/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
        client_id,
        urlencoding_lite("https://confidential-rp.example.com/callback"),
        challenge,
    );
    let ((_, _), location) = send(&app, "GET", &authorize_path, None, &[("cookie", &cookie)]).await;
    let code = url::Url::parse(&location.unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .unwrap();

    // Wrong secret is rejected.
    let dpop_key = random_signing_key();
    let bad_proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            (
                "redirect_uri",
                "https://confidential-rp.example.com/callback",
            ),
            ("client_id", client_id.as_str()),
            ("client_secret", "the-wrong-secret"),
            ("code_verifier", verifier.as_str()),
        ],
        &[("DPoP", &bad_proof)],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong secret: {body:?}");
    assert_eq!(body["error"], "invalid_client");

    // The real secret works, and the code is still unconsumed (the
    // rejected attempt above must not have burned it).
    let good_proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            (
                "redirect_uri",
                "https://confidential-rp.example.com/callback",
            ),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("code_verifier", verifier.as_str()),
        ],
        &[("DPoP", &good_proof)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "correct secret: {body:?}");
    assert_eq!(body["token_type"], "DPoP");

    Ok(())
}

/// RFC 7662 introspection exists for exactly one reason: a resource server
/// holding an opaque BroAuth access token has no other way to learn which key
/// the token is bound to, and therefore cannot perform RFC 9449 §7.1's
/// `cnf`/`jkt` check at all. These assert the shape that check depends on.
#[sqlx::test]
async fn introspection_reports_the_key_an_access_token_is_bound_to(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    // A token issued for resource server A, introspected by A (RFC 7662 §4:
    // the caller must be an authenticated protected resource, and may only
    // see its own tokens - DESIGN_DELTA #175).
    let (status, body, dpop_key) = tokens_for(
        &app,
        &state,
        "introspect-positive@example.com",
        Some(API_A),
        Some(API_A),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token: {body:?}");
    let session_id = body["access_token"].as_str().unwrap().to_string();

    // The thumbprint of the key that session is bound to, derived the same
    // way a resource server would derive it from a proof it received.
    let expected_jkt = broauth_token::verify_dpop_proof(&create_dpop_proof(
        &dpop_key,
        "GET",
        "https://broauth.test/v1/me",
    ))
    .unwrap()
    .jkt;

    let (status, body) = introspect_as(&app, API_A, &session_id, &[]).await;

    assert_eq!(status, StatusCode::OK, "introspection: {body:?}");
    assert_eq!(body["active"], json!(true), "a live session must be active");
    assert_eq!(body["token_type"], json!("DPoP"));
    assert_eq!(
        body["cnf"]["jkt"],
        json!(expected_jkt),
        "cnf.jkt must be the thumbprint of the key the session is bound to - \
         without this a resource server cannot tell a rightful holder from \
         anyone who stole the token and generated their own key"
    );
}

/// Every negative answer must be byte-identical, or this endpoint becomes an
/// oracle for whether a token ever existed.
#[sqlx::test]
async fn introspection_is_indistinguishable_for_unknown_and_malformed_tokens(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state);

    let (s1, unknown) =
        introspect_as(&app, API_A, "00000000-0000-4000-8000-000000000000", &[]).await;
    let (s2, malformed) = introspect_as(&app, API_A, "not-a-uuid", &[]).await;

    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(
        unknown,
        json!({"active": false}),
        "unknown token leaked shape"
    );
    assert_eq!(
        malformed,
        json!({"active": false}),
        "malformed token leaked shape"
    );
    assert_eq!(
        unknown, malformed,
        "the two negative answers must be identical"
    );
}

#[sqlx::test]
async fn introspection_reports_a_revoked_session_as_inactive(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    let (status, body, _key) = tokens_for(
        &app,
        &state,
        "introspect-revoked@example.com",
        Some(API_A),
        Some(API_A),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token: {body:?}");
    let session_id = body["access_token"].as_str().unwrap().to_string();

    let (status, body) = introspect_as(&app, API_A, &session_id, &[]).await;
    assert_eq!(
        body["active"],
        json!(true),
        "sanity: live before revoke {body:?}"
    );
    assert_eq!(status, StatusCode::OK);

    SessionRepository::new(&state.pool)
        .revoke(session_id.parse().unwrap())
        .await
        .unwrap();

    let (_status, after) = introspect_as(&app, API_A, &session_id, &[]).await;
    assert_eq!(
        after,
        json!({"active": false}),
        "a revoked session must introspect inactive, and reveal nothing else"
    );
}

/// RFC 7662 §2.1/§4: introspection MUST authenticate the protected resource
/// calling it. Every way of failing that - none, wrong scheme, wrong secret,
/// unknown resource, one resource's secret under another's name - is the same
/// 401 `invalid_client` with a Basic challenge, and says nothing about the
/// token, even a live one (DESIGN_DELTA #175).
#[sqlx::test]
async fn introspection_refuses_every_unauthenticated_or_misauthenticated_caller(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    let (status, body, _key) = tokens_for(
        &app,
        &state,
        "introspect-authn@example.com",
        Some(API_A),
        Some(API_A),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token: {body:?}");
    let token = body["access_token"].as_str().unwrap().to_string();

    // Sanity: the rightful resource server sees it as active.
    let (_, ok) = introspect_as(&app, API_A, &token, &[]).await;
    assert_eq!(ok["active"], json!(true), "{ok:?}");

    let cases: Vec<(&str, Option<String>)> = vec![
        ("no credentials", None),
        (
            "bearer instead of basic",
            Some(format!("Bearer {RS_A_SECRET}")),
        ),
        ("wrong secret", Some(basic_auth(API_A, "not-the-secret"))),
        (
            "unknown resource",
            Some(basic_auth("https://unknown.example", RS_A_SECRET)),
        ),
        (
            "A's secret under B's name",
            Some(basic_auth(API_B, RS_A_SECRET)),
        ),
        ("malformed basic", Some("Basic %%%".to_string())),
    ];
    for (name, auth) in cases {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/v1/oidc/introspect")
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(a) = &auth {
            builder = builder.header("authorization", a);
        }
        let response = app
            .clone()
            .oneshot(builder.body(Body::from(format!("token={token}"))).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{name}");
        let challenge = response
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(
            challenge.starts_with("Basic"),
            "{name}: challenge {challenge:?}"
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            json!({"error": "invalid_client"}),
            "{name}: must say nothing about the token"
        );
    }
}

/// No registry file => no resource server can introspect: the endpoint fails
/// closed rather than falling back to open access.
#[sqlx::test]
async fn introspection_fails_closed_when_no_resource_server_is_registered(pool: PgPool) {
    let (mut state, _guard) = test_state(pool).await;
    state.resource_servers = Default::default();
    let app = router(state);
    let (status, body) =
        introspect_as(&app, API_A, "00000000-0000-4000-8000-000000000000", &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body:?}");
    assert_eq!(body, json!({"error": "invalid_client"}));
}

#[sqlx::test]
async fn discovery_advertises_how_protected_resources_authenticate_to_introspection(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state);
    let ((status, body), _) =
        send(&app, "GET", "/.well-known/openid-configuration", None, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["introspection_endpoint_auth_methods_supported"],
        json!(["client_secret_basic"]),
        "{body:?}"
    );
}

/// The revocation feed (`routes::oidc::revocations`). It is a bulk disclosure
/// of which subjects were revoked and when, so these pin the gate as much as
/// the data.
const FEED_SECRET: &str = "a-long-random-revocation-feed-secret-value";

async fn feed_get(app: &Router, query: &str, auth: Option<&str>) -> (StatusCode, Value) {
    // A positive cursor is usable only with its generation. Bootstrap using
    // the same authenticated endpoint instead of inventing a fixture epoch.
    let mut query = query.to_owned();
    if !query.contains("generation=")
        && query.split('&').any(|part| {
            part.trim_start_matches('?')
                .strip_prefix("since=")
                .is_some_and(|n| n != "0")
        })
    {
        let mut bootstrap = Request::builder().uri("/v1/oidc/revocations?since=0");
        if let Some(a) = auth {
            bootstrap = bootstrap.header("Authorization", a);
        }
        let response = app
            .clone()
            .oneshot(bootstrap.body(Body::empty()).unwrap())
            .await
            .unwrap();
        if response.status() == StatusCode::OK {
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            query.push_str(&format!(
                "&generation={}",
                body["generation"].as_str().unwrap()
            ));
        }
    }

    let mut builder = Request::builder()
        .method("GET")
        .uri(format!("/v1/oidc/revocations{query}"));
    if let Some(a) = auth {
        builder = builder.header("Authorization", a);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[sqlx::test]
async fn revocation_feed_is_absent_entirely_when_no_secret_is_configured(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    assert!(
        state.revocation_feed_token.is_none(),
        "the feed must be off unless an operator opts in"
    );
    let app = router(state);

    let (status, _) = feed_get(&app, "?since=0", Some(&format!("Bearer {FEED_SECRET}"))).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an unconfigured feed must look absent, not merely locked - 401 would \
         confirm the capability exists on a deployment that never asked for it"
    );
}

#[sqlx::test]
async fn revocation_feed_rejects_a_missing_or_wrong_secret(pool: PgPool) {
    let (mut state, _guard) = test_state(pool).await;
    state.revocation_feed_token = Some(FEED_SECRET.to_string());
    let app = router(state);

    let (no_auth, _) = feed_get(&app, "?since=0", None).await;
    assert_eq!(no_auth, StatusCode::UNAUTHORIZED);

    let (wrong, _) = feed_get(&app, "?since=0", Some("Bearer not-the-secret")).await;
    assert_eq!(wrong, StatusCode::UNAUTHORIZED);

    // Same length as the real secret: the comparison must not be a prefix test.
    let same_len = "b".repeat(FEED_SECRET.len());
    let (near, _) = feed_get(&app, "?since=0", Some(&format!("Bearer {same_len}"))).await;
    assert_eq!(near, StatusCode::UNAUTHORIZED);
}

#[sqlx::test]
async fn revocation_feed_returns_events_in_sequence_order_with_an_advancing_cursor(pool: PgPool) {
    let (mut state, _guard) = test_state(pool).await;
    state.revocation_feed_token = Some(FEED_SECRET.to_string());
    let app = router(state.clone());
    let auth = format!("Bearer {FEED_SECRET}");

    let email = "feed-user@example.com";
    let password = b"a perfectly good password";
    let user_id = register_user(&app, email, password).await;
    let subject: uuid::Uuid = user_id.parse().unwrap();

    let repo = broauth_server::repository::RevocationEventRepository::new(&state.pool);
    for kind in ["logout", "account_disabled", "credential_revoked"] {
        repo.record(kind, subject, &json!({"events": {}}))
            .await
            .unwrap();
    }

    let (status, body) = feed_get(&app, "?since=0", Some(&auth)).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let events = body["events"].as_array().unwrap();
    assert_eq!(
        events.len(),
        3,
        "all three events must be returned: {body:?}"
    );

    let seqs: Vec<i64> = events
        .iter()
        .map(|e| e["sequence_number"].as_i64().unwrap())
        .collect();
    assert!(
        seqs.windows(2).all(|w| w[0] < w[1]),
        "events must be strictly ascending by sequence number: {seqs:?}"
    );
    assert_eq!(events[0]["event_type"], json!("logout"));
    assert_eq!(events[0]["subject_id"], json!(user_id));
    assert_eq!(body["next_since"], json!(*seqs.last().unwrap()));
    assert_eq!(body["has_more"], json!(false));
    assert_eq!(body["oldest_available"], json!(seqs[0]));

    // Polling again from the returned cursor yields nothing new and does not
    // move the cursor backwards.
    let (_, empty) = feed_get(
        &app,
        &format!("?since={}", seqs.last().unwrap()),
        Some(&auth),
    )
    .await;
    assert_eq!(empty["events"].as_array().unwrap().len(), 0);
    assert_eq!(empty["next_since"], json!(*seqs.last().unwrap()));

    // The set_payload is deliberately not exposed.
    assert!(
        events[0].get("set_payload").is_none(),
        "the feed must not return the full Security Event Token"
    );
}

#[sqlx::test]
async fn revocation_feed_bounds_the_page_and_reports_more(pool: PgPool) {
    let (mut state, _guard) = test_state(pool).await;
    state.revocation_feed_token = Some(FEED_SECRET.to_string());
    let app = router(state.clone());
    let auth = format!("Bearer {FEED_SECRET}");

    let user_id = register_user(&app, "feed-page@example.com", b"a perfectly good password").await;
    let subject: uuid::Uuid = user_id.parse().unwrap();
    let repo = broauth_server::repository::RevocationEventRepository::new(&state.pool);
    for _ in 0..5 {
        repo.record("logout", subject, &json!({})).await.unwrap();
    }

    let (_, page) = feed_get(&app, "?since=0&limit=2", Some(&auth)).await;
    assert_eq!(page["events"].as_array().unwrap().len(), 2);
    assert_eq!(
        page["has_more"],
        json!(true),
        "a full page must tell the consumer to poll again immediately"
    );

    // A consumer asking for more than the cap gets the cap, not an error.
    let (status, big) = feed_get(&app, "?since=0&limit=100000", Some(&auth)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(big["events"].as_array().unwrap().len() <= 1000);
}

/// If the feed moves backwards under a consumer - a restore from a backup
/// older than its cursor - an empty page would read as "nothing new" and the
/// consumer would keep serving stale cached authorization decisions. It must
/// be told instead.
#[sqlx::test]
async fn revocation_feed_reports_a_cursor_that_is_ahead_of_the_feed(pool: PgPool) {
    let (mut state, _guard) = test_state(pool).await;
    state.revocation_feed_token = Some(FEED_SECRET.to_string());
    let app = router(state.clone());
    let auth = format!("Bearer {FEED_SECRET}");

    let user_id = register_user(&app, "feed-ahead@example.com", b"a perfectly good password").await;
    let subject: uuid::Uuid = user_id.parse().unwrap();
    broauth_server::repository::RevocationEventRepository::new(&state.pool)
        .record("logout", subject, &json!({}))
        .await
        .unwrap();

    let (status, body) = feed_get(&app, "?since=999999999", Some(&auth)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
    assert_eq!(body["error"], json!("cursor_ahead_of_feed"));
    assert!(
        body["newest_available"].as_i64().is_some(),
        "the consumer needs to know where the feed actually ends: {body:?}"
    );
}

/// The refresh grant supersedes a session, and until migration 0023 the feed
/// did not carry it - the single most frequent way a session stops being
/// valid was invisible to every caching resource server
/// (docs/ACCESS_TOKEN_FORMAT.md).
#[sqlx::test]
async fn superseding_a_session_writes_a_feed_event_in_the_same_transaction(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    let user_id: uuid::Uuid =
        register_user(&app, "supersede@example.com", b"a perfectly good password")
            .await
            .parse()
            .unwrap();

    let sessions = SessionRepository::new(&state.pool);
    let jkt = "a-stable-thumbprint-for-this-test";
    let ttl = chrono::Utc::now() + chrono::Duration::seconds(3600);

    // First call supersedes nothing.
    let first = sessions
        .revoke_and_create(jkt, user_id, ttl, None)
        .await
        .unwrap();
    let after_first: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM revocation_events WHERE event_type = 'session_superseded'",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(
        after_first, 0,
        "a first session for a key supersedes nothing - emitting an event would \
         cost every feed consumer a needless cache flush for this subject"
    );

    // Second call supersedes the first.
    let second = sessions
        .revoke_and_create(jkt, user_id, ttl, None)
        .await
        .unwrap();
    assert_ne!(first, second);

    let (event_subject, payload): (uuid::Uuid, serde_json::Value) = sqlx::query_as(
        "SELECT subject_id, set_payload FROM revocation_events
         WHERE event_type = 'session_superseded' ORDER BY sequence_number DESC LIMIT 1",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(event_subject, user_id, "the feed keys on subject");
    assert_eq!(
        payload["superseded_session_ids"],
        json!([first.to_string()]),
        "the event must name the session it superseded: {payload}"
    );
    assert_eq!(payload["reason"], json!("refresh"));

    // Same transaction: the revocation and the event are both visible, and a
    // consumer reading the feed can never see one without the other.
    let old_still_active = sessions.find_active_by_id(first).await.unwrap();
    assert!(
        old_still_active.is_none(),
        "the superseded session must be revoked wherever its event is visible"
    );
    assert!(
        sessions.find_active_by_id(second).await.unwrap().is_some(),
        "the replacement session must be live"
    );
}

/// The event has to reach the feed endpoint, not merely the table.
#[sqlx::test]
async fn a_superseded_session_appears_on_the_revocation_feed(pool: PgPool) {
    let (mut state, _guard) = test_state(pool).await;
    state.revocation_feed_token = Some(FEED_SECRET.to_string());
    let app = router(state.clone());
    let auth = format!("Bearer {FEED_SECRET}");
    let user_id: uuid::Uuid = register_user(
        &app,
        "supersede-feed@example.com",
        b"a perfectly good password",
    )
    .await
    .parse()
    .unwrap();

    let sessions = SessionRepository::new(&state.pool);
    let jkt = "another-stable-thumbprint";
    let ttl = chrono::Utc::now() + chrono::Duration::seconds(3600);
    sessions
        .revoke_and_create(jkt, user_id, ttl, None)
        .await
        .unwrap();

    let (_, before) = feed_get(&app, "?since=0", Some(&auth)).await;
    let cursor = before["next_since"].as_i64().unwrap();

    sessions
        .revoke_and_create(jkt, user_id, ttl, None)
        .await
        .unwrap();

    let (status, body) = feed_get(&app, &format!("?since={cursor}"), Some(&auth)).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let events = body["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "exactly the supersession: {body:?}");
    assert_eq!(events[0]["event_type"], json!("session_superseded"));
    assert_eq!(events[0]["subject_id"], json!(user_id.to_string()));
    assert_ne!(
        events[0]["event_type"],
        json!("logout"),
        "a routine rotation must be distinguishable from a security revocation"
    );
}

/// Retention prunes ONLY the routine rotation events. `revocation_events` is
/// an append-only SSF/audit trail and what "delete" means against it is an
/// open question (docs/DESIGN_SUMMARY.md item 5) - `session_superseded` is
/// exempt from that question because it records a token rotation, not a
/// security event, and it is the only type that grows without bound.
#[sqlx::test]
async fn retention_prunes_supersessions_and_keeps_every_security_revocation(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    let user_id: uuid::Uuid =
        register_user(&app, "retention@example.com", b"a perfectly good password")
            .await
            .parse()
            .unwrap();

    let repo = broauth_server::repository::RevocationEventRepository::new(&state.pool);
    for kind in [
        "session_superseded",
        "logout",
        "account_disabled",
        "credential_revoked",
        "account_recovered",
    ] {
        repo.record(kind, user_id, &json!({})).await.unwrap();
    }
    // Age every row well past the window.
    sqlx::query("UPDATE revocation_events SET occurred_at = now() - interval '48 hours'")
        .execute(&state.pool)
        .await
        .unwrap();

    let deleted = repo.prune_supersessions_older_than(3600).await.unwrap();
    assert_eq!(deleted, 1, "exactly the one session_superseded row");

    let remaining: Vec<String> =
        sqlx::query_scalar("SELECT event_type FROM revocation_events ORDER BY event_type")
            .fetch_all(&state.pool)
            .await
            .unwrap();
    assert_eq!(
        remaining,
        vec![
            "account_disabled",
            "account_recovered",
            "credential_revoked",
            "logout"
        ],
        "every security revocation type must survive retention: {remaining:?}"
    );
}

/// A consumer that fell off the retained window must be told, not quietly
/// handed a page starting after the events it missed. Returning 200 there is
/// the fail-OPEN outcome: it would keep serving a cache that revocations it
/// never saw have already invalidated.
#[sqlx::test]
async fn a_cursor_behind_the_retention_window_is_refused_not_silently_skipped(pool: PgPool) {
    let (mut state, _guard) = test_state(pool).await;
    state.revocation_feed_token = Some(FEED_SECRET.to_string());
    let app = router(state.clone());
    let auth = format!("Bearer {FEED_SECRET}");
    let user_id: uuid::Uuid =
        register_user(&app, "behind@example.com", b"a perfectly good password")
            .await
            .parse()
            .unwrap();

    let repo = broauth_server::repository::RevocationEventRepository::new(&state.pool);
    for _ in 0..5 {
        repo.record("session_superseded", user_id, &json!({}))
            .await
            .unwrap();
    }
    let stale_cursor: i64 =
        sqlx::query_scalar("SELECT min(sequence_number) FROM revocation_events")
            .fetch_one(&state.pool)
            .await
            .unwrap();

    // Prune everything, then add a fresh event so the feed is non-empty and
    // its oldest sequence number is far above the consumer's cursor.
    sqlx::query("UPDATE revocation_events SET occurred_at = now() - interval '48 hours'")
        .execute(&state.pool)
        .await
        .unwrap();
    repo.prune_supersessions_older_than(3600).await.unwrap();
    repo.record("logout", user_id, &json!({})).await.unwrap();

    let (status, body) = feed_get(&app, &format!("?since={stale_cursor}"), Some(&auth)).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a cursor below the retained window must be refused: {body:?}"
    );
    assert_eq!(body["error"], json!("cursor_behind_retention"));
    assert!(body["oldest_available"].as_i64().is_some());

    // The documented rebuild path must actually work.
    let (rebuilt, page) = feed_get(&app, "?since=0", Some(&auth)).await;
    assert_eq!(
        rebuilt,
        StatusCode::OK,
        "since=0 is the rebuild cursor and must always be accepted: {page:?}"
    );
    assert_eq!(page["events"].as_array().unwrap().len(), 1);
}

// ===========================================================================
// Audience restriction (RFC 8707 resource indicators)
// ===========================================================================
//
// Access tokens are opaque session ids validated by introspection, so the
// audience lives on the session and is reported as `aud`. A token requested
// for resource A must be refused wherever audience B is checked - by
// introspection when the resource server names itself, and by the resource
// server comparing `aud`. A token requested with no resource is first-party:
// its audience is the issuer.

const API_A: &str = "https://api-a.example";
const API_B: &str = "https://api-b.example";

/// Runs authorize (optionally with `resource`) and the code exchange
/// (optionally with its own `resource`), returning the token response.
async fn tokens_for(
    app: &Router,
    state: &AppState,
    email: &str,
    authorize_resource: Option<&str>,
    token_resource: Option<&str>,
) -> (StatusCode, Value, SigningKey) {
    let password = b"audience restriction password";
    let user_id: Uuid = register_user(app, email, password).await.parse().unwrap();
    seed_client(state, "test-client", "https://rp.example.com/callback").await;
    let browser_session_id = seed_browser_session(state, user_id).await;
    let cookie = format!("{BROWSER_SESSION_COOKIE}={browser_session_id}");

    let (verifier, challenge) = pkce_pair();
    let mut authorize_path = format!(
        "/v1/oidc/authorize?response_type=code&client_id=test-client&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
        urlencoding_lite("https://rp.example.com/callback"),
        challenge,
    );
    if let Some(resource) = authorize_resource {
        authorize_path.push_str(&format!("&resource={}", urlencoding_lite(resource)));
    }
    let ((status, body), location) =
        send(app, "GET", &authorize_path, None, &[("cookie", &cookie)]).await;
    assert!(status.is_redirection(), "authorize: {status} {body:?}");
    let code = url::Url::parse(&location.unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .expect("authorize must issue a code");

    let dpop_key = random_signing_key();
    let proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", "https://rp.example.com/callback"),
        ("client_id", "test-client"),
        ("code_verifier", verifier.as_str()),
    ];
    if let Some(resource) = token_resource {
        form.push(("resource", resource));
    }
    let (status, body) = send_form(app, "/v1/oidc/token", &form, &[("DPoP", &proof)]).await;
    (status, body, dpop_key)
}

#[sqlx::test]
async fn a_token_minted_for_one_resource_is_refused_for_another(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    let (status, body, _key) =
        tokens_for(&app, &state, "aud-a@example.com", Some(API_A), Some(API_A)).await;
    assert_eq!(status, StatusCode::OK, "token: {body:?}");
    let token = body["access_token"].as_str().unwrap().to_string();

    let (_, plain) = introspect_as(&app, API_A, &token, &[]).await;
    assert_eq!(plain["active"], json!(true), "{plain:?}");
    assert_eq!(
        plain["aud"],
        json!(API_A),
        "introspection must report the token's audience: {plain:?}"
    );

    let (_, as_a) = introspect_as(&app, API_A, &token, &[("resource", API_A)]).await;
    assert_eq!(
        as_a["active"],
        json!(true),
        "resource server A must accept its own token: {as_a:?}"
    );

    // Resource server B, authenticated as itself, must learn nothing about
    // A's token - enforced by the issuer, not left to B's own `aud` check.
    let (_, as_b) = introspect_as(&app, API_B, &token, &[]).await;
    assert_eq!(
        as_b,
        json!({"active": false}),
        "a token minted for resource A must be inactive to resource B"
    );

    // A cannot ask on B's behalf either: `resource` must name the caller.
    let (_, a_for_b) = introspect_as(&app, API_A, &token, &[("resource", API_B)]).await;
    assert_eq!(
        a_for_b,
        json!({"active": false}),
        "resource server A naming resource B must get nothing"
    );
}

#[sqlx::test]
async fn a_first_party_session_has_the_issuer_as_its_audience(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state);
    register_user(
        &app,
        "aud-first-party@example.com",
        b"a perfectly good password",
    )
    .await;
    let (session_id, _key) = login_user(
        &app,
        "aud-first-party@example.com",
        b"a perfectly good password",
    )
    .await;

    // Since DESIGN_DELTA #175 a first-party session (audience = the issuer)
    // is inactive to EVERY authenticated resource server, so its `aud` is no
    // longer observable through introspection; this now pins that stronger
    // property. (Its use at first-party endpoints is covered by the login and
    // /v1/me tests.)
    for rs in [API_A, API_B] {
        let (status, body) = introspect_as(&app, rs, &session_id, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({"active": false}),
            "a first-party session must be inactive to resource server {rs}"
        );
    }
    let (_, as_api) = introspect_as(&app, API_A, &session_id, &[("resource", API_A)]).await;
    assert_eq!(
        as_api,
        json!({"active": false}),
        "a first-party session must not be accepted by an external resource server"
    );
}

#[sqlx::test]
async fn a_resource_bound_token_is_refused_by_first_party_endpoints_but_not_userinfo(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    let (status, body, key) = tokens_for(
        &app,
        &state,
        "aud-first-party-refusal@example.com",
        Some(API_A),
        Some(API_A),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token: {body:?}");
    let token = body["access_token"].as_str().unwrap().to_string();

    let me_proof = create_dpop_proof_with_ath(&key, "GET", "https://broauth.test/v1/me", &token);
    let ((me_status, me_body), _) = send(
        &app,
        "GET",
        "/v1/me",
        None,
        &[
            ("DPoP", &me_proof),
            ("Authorization", &format!("DPoP {token}")),
        ],
    )
    .await;
    assert_eq!(
        me_status,
        StatusCode::UNAUTHORIZED,
        "a token for an external resource must not act as a first-party session: {me_body:?}"
    );

    let ui_proof =
        create_dpop_proof_with_ath(&key, "GET", "https://broauth.test/v1/oidc/userinfo", &token);
    let ((ui_status, ui_body), _) = send(
        &app,
        "GET",
        "/v1/oidc/userinfo",
        None,
        &[
            ("DPoP", &ui_proof),
            ("Authorization", &format!("DPoP {token}")),
        ],
    )
    .await;
    assert_eq!(
        ui_status,
        StatusCode::OK,
        "OIDC Core 5.3: userinfo accepts the access token the token endpoint issued: {ui_body:?}"
    );
}

#[sqlx::test]
async fn the_token_request_cannot_change_the_authorized_resource(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    let (status, body, _key) = tokens_for(
        &app,
        &state,
        "aud-swap@example.com",
        Some(API_A),
        Some(API_B),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert_eq!(body["error"], json!("invalid_target"), "{body:?}");
}

#[sqlx::test]
async fn a_refresh_cannot_change_the_resource_and_keeps_the_original_audience(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    let (status, body, key) = tokens_for(
        &app,
        &state,
        "aud-refresh@example.com",
        Some(API_A),
        Some(API_A),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token: {body:?}");
    let refresh = body["refresh_token"].as_str().unwrap().to_string();

    let proof = create_dpop_proof(&key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", "test-client"),
            ("resource", API_B),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert_eq!(body["error"], json!("invalid_target"), "{body:?}");

    let proof = create_dpop_proof(&key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", "test-client"),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "refresh: {body:?}");
    let refreshed = body["access_token"].as_str().unwrap().to_string();
    let (_, info) = introspect_as(&app, API_A, &refreshed, &[]).await;
    assert_eq!(
        info["aud"],
        json!(API_A),
        "a refreshed token keeps the authorized audience: {info:?}"
    );
}

#[sqlx::test]
async fn authorize_rejects_a_resource_that_is_not_an_absolute_uri_without_a_fragment(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    let user_id: Uuid = register_user(
        &app,
        "aud-bad-resource@example.com",
        b"a perfectly good password",
    )
    .await
    .parse()
    .unwrap();
    seed_client(&state, "test-client", "https://rp.example.com/callback").await;
    let browser_session_id = seed_browser_session(&state, user_id).await;
    let cookie = format!("{BROWSER_SESSION_COOKIE}={browser_session_id}");
    let (_verifier, challenge) = pkce_pair();
    for bad in ["relative/path", "https://api.example/x#fragment"] {
        let path = format!(
            "/v1/oidc/authorize?response_type=code&client_id=test-client&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256&resource={}",
            urlencoding_lite("https://rp.example.com/callback"),
            challenge,
            urlencoding_lite(bad),
        );
        let ((status, body), location) =
            send(&app, "GET", &path, None, &[("cookie", &cookie)]).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "resource {bad:?} must be refused, not issued a code (location: {location:?}): {body:?}"
        );
        assert_eq!(body["error"], json!("invalid_target"), "{body:?}");
    }
}

// RFC 7009 §2.2: invalid tokens still receive 200, after client authentication.
#[sqlx::test]
async fn revocation_closure_rfc7009_unknown_and_dead(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    seed_client(&state, "revoker", "https://rp.test/revoker").await;
    for hint in ["access_token", "refresh_token", "unknown_hint"] {
        let (status, _) = send_form(
            &app,
            "/v1/oidc/revoke",
            &[
                ("client_id", "revoker"),
                ("token", "unknown-token"),
                ("token_type_hint", hint),
            ],
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _) = send_form(
        &app,
        "/v1/oidc/revoke",
        &[("client_id", "not-registered"), ("token", "unknown-token")],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test]
async fn revocation_closure_rfc7009_refresh_cascades_and_is_atomic(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    let (status, tokens, _) = tokens_for(
        &app,
        &state,
        "rfc-refresh@example.test",
        Some(API_A),
        Some(API_A),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = tokens["refresh_token"].as_str().unwrap();
    let access = tokens["access_token"].as_str().unwrap();
    let (status, _) = send_form(
        &app,
        "/v1/oidc/revoke",
        &[
            ("client_id", "test-client"),
            ("token", token),
            ("token_type_hint", "access_token"),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        introspect_as(&app, API_A, access, &[]).await.1["active"],
        json!(false)
    );
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM revocation_events")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(events, 1);
    let (status, _) = send_form(
        &app,
        "/v1/oidc/revoke",
        &[("client_id", "test-client"), ("token", token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM revocation_events")
            .fetch_one(&state.pool)
            .await
            .unwrap(),
        1
    );
}

#[sqlx::test]
async fn revocation_closure_rfc7009_access_ownership(pool: PgPool) {
    let (state, _guard) = test_state(pool).await;
    let app = router(state.clone());
    let (status, tokens, _) = tokens_for(
        &app,
        &state,
        "rfc-access@example.test",
        Some(API_A),
        Some(API_A),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    seed_client(&state, "other-client", "https://rp.test/other").await;
    let access = tokens["access_token"].as_str().unwrap();
    let (status, _) = send_form(
        &app,
        "/v1/oidc/revoke",
        &[("client_id", "other-client"), ("token", access)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        introspect_as(&app, API_A, access, &[]).await.1["active"],
        json!(true)
    );
    let (status, _) = send_form(
        &app,
        "/v1/oidc/revoke",
        &[("client_id", "test-client"), ("token", access)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        introspect_as(&app, API_A, access, &[]).await.1["active"],
        json!(false)
    );
}

// ---------------------------------------------------------------------
// The owner's existing access while the account is locked
// (docs/DESIGN_DELTA.md item 188). The failed-login lock is reached by
// failures that prove nothing about the owner's existing grants, so each of
// them must keep working for the owner while `locked_until` is in the
// future. The lock is set directly so these tests isolate the property from
// how a lock is reached (api_tests and rate_limit_redesign_tests cover that).
// ---------------------------------------------------------------------

async fn lock_account_now(state: &AppState, user_id: Uuid) {
    sqlx::query("UPDATE users SET locked_until=now()+interval '15 minutes' WHERE id=$1")
        .bind(user_id)
        .execute(&state.pool)
        .await
        .unwrap();
}

/// Redeem `code` for tokens with `dpop_key`; returns (access_token, refresh_token).
async fn redeem_code(
    app: &Router,
    code: &str,
    verifier: &str,
    dpop_key: &SigningKey,
) -> (String, String) {
    let proof = create_dpop_proof(dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", "https://rp.example.com/callback"),
            ("client_id", "test-client"),
            ("code_verifier", verifier),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "code exchange before the lock: {body:?}"
    );
    (
        body["access_token"].as_str().unwrap().to_string(),
        body["refresh_token"].as_str().unwrap().to_string(),
    )
}

#[sqlx::test]
async fn owner_access_token_keeps_working_while_the_account_is_locked(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    let (code, verifier, user_id) = setup_valid_code(&app, &state).await;
    let dpop_key = random_signing_key();
    let (access_token, _) = redeem_code(&app, &code, &verifier, &dpop_key).await;

    lock_account_now(&state, user_id).await;

    let proof = create_dpop_proof_with_ath(
        &dpop_key,
        "GET",
        "https://broauth.test/v1/oidc/userinfo",
        &access_token,
    );
    let ((status, body), _) = send(
        &app,
        "GET",
        "/v1/oidc/userinfo",
        None,
        &[
            ("DPoP", &proof),
            ("Authorization", &format!("DPoP {access_token}")),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the owner's existing access token must keep working while the account is locked: {body:?}"
    );
    Ok(())
}

#[sqlx::test]
async fn owner_refresh_keeps_working_while_the_account_is_locked(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    let (code, verifier, user_id) = setup_valid_code(&app, &state).await;
    let dpop_key = random_signing_key();
    let (_, refresh_token) = redeem_code(&app, &code, &verifier, &dpop_key).await;

    lock_account_now(&state, user_id).await;

    let proof = create_dpop_proof(&dpop_key, "POST", "https://broauth.test/v1/oidc/token");
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", "test-client"),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the owner's app must still be able to refresh while the account is locked: {body:?}"
    );
    Ok(())
}

#[sqlx::test]
async fn owner_code_exchange_completes_while_the_account_is_locked(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    // The code is issued to the owner before the lock.
    let (code, verifier, user_id) = setup_valid_code(&app, &state).await;

    lock_account_now(&state, user_id).await;

    let proof = create_dpop_proof(
        &random_signing_key(),
        "POST",
        "https://broauth.test/v1/oidc/token",
    );
    let (status, body) = send_form(
        &app,
        "/v1/oidc/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://rp.example.com/callback"),
            ("client_id", "test-client"),
            ("code_verifier", verifier.as_str()),
        ],
        &[("DPoP", &proof)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the owner's sign-in to an app, already authorized, must complete while the account is locked: {body:?}"
    );
    Ok(())
}

#[sqlx::test]
async fn owner_single_sign_on_keeps_working_while_the_account_is_locked(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state.clone());
    let user_id: Uuid = register_user(&app, "sso-owner@example.com", b"sso owner password")
        .await
        .parse()
        .unwrap();
    seed_client(&state, "test-client", "https://rp.example.com/callback").await;
    let browser_session_id = seed_browser_session(&state, user_id).await;
    let cookie = format!("{BROWSER_SESSION_COOKIE}={browser_session_id}");

    lock_account_now(&state, user_id).await;

    let (_verifier, challenge) = pkce_pair();
    let path = format!(
        "/v1/oidc/authorize?response_type=code&client_id=test-client&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
        urlencoding_lite("https://rp.example.com/callback"),
        challenge,
    );
    let ((status, _), location) = send(&app, "GET", &path, None, &[("cookie", &cookie)]).await;
    let location = location.unwrap_or_default();
    assert!(
        status.is_redirection() && location.starts_with("https://rp.example.com/callback?"),
        "the owner's existing single sign-on session must keep signing them in to apps while the \
         account is locked; got {status} -> {location}"
    );
    Ok(())
}
