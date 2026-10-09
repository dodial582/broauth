//! Real, database-backed integration tests for the admin surface
//! (docs/NEXT_PHASE_PLAN.md Phase 3) against the actual `Router`,
//! following the same real-HTTP-call, no-mocked-layer discipline every
//! other test file in this crate already uses. The admin credential
//! itself is built via the exact same public API `bin/admin-setup.rs`
//! uses (`credential::issue_credential_with_lifetime` +
//! `broauth_token::create_dpop_proof`/`verify_dpop_proof` for its `jkt`),
//! not a shortcut construction.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_opaque::{client_register_finish, client_register_start};
use broauth_server::credential::issue_credential_with_lifetime;
// Rate-limit-free: this file tests admin-session/credential logic, not
// rate limiting itself (see `tests/rate_limit_tests.rs` for that) - the
// real, rate-limited `router` is used only there.
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
use broauth_token::create_dpop_proof;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use rand_core::RngCore;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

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
    admin_credential: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(proof) = dpop {
        builder = builder.header("DPoP", proof);
    }
    if let Some(cred) = admin_credential {
        builder = builder.header("X-Admin-Credential", cred);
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

async fn register_user(app: &Router, email: &str, password: &[u8]) -> String {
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
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register/finish: {body:?}");
    body["user_id"].as_str().unwrap().to_string()
}

/// Builds a real admin credential and its matching DPoP key, exactly the
/// way `bin/admin-setup.rs` does - a genuine FROST signing ceremony
/// against the real test signers, not a hand-crafted fixture.
async fn build_admin_credential(state: &AppState) -> (String, SigningKey, Uuid) {
    let admin_key = random_signing_key();
    let admin_pk = admin_key.verifying_key().to_bytes();
    let admin_id = Uuid::new_v4();

    let throwaway_proof = create_dpop_proof(&admin_key, "GET", "https://admin-setup.invalid/x");
    let jkt = broauth_token::verify_dpop_proof(&throwaway_proof)
        .unwrap()
        .jkt;

    let claims: BTreeMap<String, Value> = json!({
        "role": "admin",
        "admin_id": admin_id.to_string(),
        "jkt": jkt,
    })
    .as_object()
    .cloned()
    .unwrap()
    .into_iter()
    .collect();

    let credential = issue_credential_with_lifetime(
        &state.issuer,
        &state.http_client,
        admin_pk,
        claims,
        30 * 24 * 3600,
    )
    .await
    .unwrap();

    let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&credential).unwrap());
    (header, admin_key, admin_id)
}

#[sqlx::test]
async fn admin_endpoints_require_admin_credential(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, _) = send(&app, "GET", "/v1/admin/users", None, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[sqlx::test]
async fn admin_endpoints_reject_a_user_role_credential(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool.clone()).await;
    let app = router(state.clone());

    // A genuine, validly-signed credential - just not an admin one.
    let device_key = random_signing_key();
    let device_pk = device_key.verifying_key().to_bytes();
    let throwaway_proof = create_dpop_proof(&device_key, "GET", "https://x.invalid/x");
    let jkt = broauth_token::verify_dpop_proof(&throwaway_proof)
        .unwrap()
        .jkt;
    let claims: BTreeMap<String, Value> = json!({ "role": "user", "jkt": jkt })
        .as_object()
        .cloned()
        .unwrap()
        .into_iter()
        .collect();
    let credential =
        issue_credential_with_lifetime(&state.issuer, &state.http_client, device_pk, claims, 3600)
            .await
            .unwrap();
    let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&credential).unwrap());

    let proof = create_dpop_proof(&device_key, "GET", "https://broauth.test/v1/admin/users");
    let (status, _) = send(
        &app,
        "GET",
        "/v1/admin/users",
        None,
        Some(&proof),
        Some(&header),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[sqlx::test]
async fn admin_credential_without_matching_dpop_key_is_rejected(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let (admin_header, _real_admin_key, _admin_id) = build_admin_credential(&state).await;
    let app = router(state);

    // A different key than the one the credential's `jkt` claim names.
    let attacker_key = random_signing_key();
    let proof = create_dpop_proof(&attacker_key, "GET", "https://broauth.test/v1/admin/users");
    let (status, _) = send(
        &app,
        "GET",
        "/v1/admin/users",
        None,
        Some(&proof),
        Some(&admin_header),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[sqlx::test]
async fn admin_can_list_users_disable_account_and_view_audit_log(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let (admin_header, admin_key, _admin_id) = build_admin_credential(&state).await;
    let app = router(state);

    let alice_id = register_user(&app, "alice-admin-test@example.com", b"password1").await;
    let _bob_id = register_user(&app, "bob-admin-test@example.com", b"password2").await;

    let list_proof = create_dpop_proof(&admin_key, "GET", "https://broauth.test/v1/admin/users");
    let (status, body) = send(
        &app,
        "GET",
        "/v1/admin/users",
        None,
        Some(&list_proof),
        Some(&admin_header),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "admin list users: {body:?}");
    let users = body.as_array().unwrap();
    assert!(users.len() >= 2);
    assert!(
        users
            .iter()
            .any(|u| u["email"] == "alice-admin-test@example.com")
    );

    let disable_path = format!("/v1/admin/users/{alice_id}/disable");
    let disable_proof = create_dpop_proof(
        &admin_key,
        "POST",
        &format!("https://broauth.test{disable_path}"),
    );
    let (status, body) = send(
        &app,
        "POST",
        &disable_path,
        None,
        Some(&disable_proof),
        Some(&admin_header),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "admin disable user: {body:?}");

    let audit_proof =
        create_dpop_proof(&admin_key, "GET", "https://broauth.test/v1/admin/audit-log");
    let (status, body) = send(
        &app,
        "GET",
        "/v1/admin/audit-log",
        None,
        Some(&audit_proof),
        Some(&admin_header),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "admin audit log: {body:?}");
    let entries = body.as_array().unwrap();
    let entry = entries
        .iter()
        .find(|e| e["event_type"] == "admin_disabled_account" && e["subject_id"] == alice_id)
        .expect("audit log should contain the disable action");
    assert_eq!(entry["subject_id"], alice_id);
    Ok(())
}

/// The core bug fix under test: a revoked admin credential must be
/// rejected the instant it's revoked, not merely once its (30-day)
/// natural expiry eventually arrives - the exact gap
/// `docs/DESIGN_DELTA.md` item 66 named explicitly as unresolved.
#[sqlx::test]
async fn revoked_admin_credential_is_rejected_immediately_not_at_expiry(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    // A second, independent admin credential does the revoking - modeling
    // a real operator response to a leaked or suspected-compromised
    // credential, not self-revocation.
    let (revoker_header, revoker_key, _revoker_id) = build_admin_credential(&state).await;
    let (victim_header, victim_key, victim_admin_id) = build_admin_credential(&state).await;
    let app = router(state);

    // The credential is genuinely valid before revocation - proves the
    // rejection below is really caused by revocation, not some unrelated
    // misconfiguration.
    let list_proof = create_dpop_proof(&victim_key, "GET", "https://broauth.test/v1/admin/users");
    let (status, body) = send(
        &app,
        "GET",
        "/v1/admin/users",
        None,
        Some(&list_proof),
        Some(&victim_header),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "before revocation: {body:?}");

    let revoke_path = format!("/v1/admin/credentials/{victim_admin_id}/revoke");
    let revoke_proof = create_dpop_proof(
        &revoker_key,
        "POST",
        &format!("https://broauth.test{revoke_path}"),
    );
    let (status, body) = send(
        &app,
        "POST",
        &revoke_path,
        None,
        Some(&revoke_proof),
        Some(&revoker_header),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "revoke call: {body:?}");

    // Immediately rejected - the credential's own `expires_at` is still
    // 30 days out; nothing about its signature, role, or jkt changed.
    let list_proof_again =
        create_dpop_proof(&victim_key, "GET", "https://broauth.test/v1/admin/users");
    let (status, body) = send(
        &app,
        "GET",
        "/v1/admin/users",
        None,
        Some(&list_proof_again),
        Some(&victim_header),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "after revocation: {body:?}"
    );
    assert_eq!(body["error_code"], "admin_invalid");
    Ok(())
}
