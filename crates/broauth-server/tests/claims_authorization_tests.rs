//! Coordinator-authorization-invariant tests (docs/AUDIT_NOTES.md's "what
//! an auditor should look at first" section): `credential::issue_credential`
//! and `credential::issue_credential_with_lifetime` sign whatever `claims`
//! they are handed through a real FROST ceremony - a valid signature says
//! nothing about whether the bytes it covers *should* have been signed.
//! `admin::AdminSession` trusts a validly-signed credential's
//! `claims["role"] == "admin"` (plus a matching `jkt` and non-revocation) as
//! sufficient proof of admin authority, with no way to tell "issued by
//! `bin/admin-setup.rs`" apart from "issued by the public, unauthenticated
//! `register/finish`/`recovery/redeem` endpoints" - both go through the
//! exact same `issue_credential` machinery.
//!
//! Before the fix these tests exercise, `routes::register::claims_as_map`
//! (shared by both public paths) copied whatever JSON object a caller sent
//! straight into the signed credential, including `role`, `admin_id`, and
//! `jkt` - the exact three claim keys `AdminSession` reads. A real,
//! unauthenticated attacker could `register/finish` with
//! `claims: {"role": "admin", "admin_id": "<attacker-chosen-uuid>", "jkt":
//! "<attacker's own key's thumbprint>"}` and receive a genuinely,
//! correctly FROST-signed admin credential back - a complete authentication
//! bypass of the entire admin surface, requiring no privileged access of
//! any kind. See docs/DESIGN_DELTA.md's coordinator-authorization-review
//! entry for the full account.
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
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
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

fn random_device_pk() -> [u8; 32] {
    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed).verifying_key().to_bytes()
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

async fn send(app: &Router, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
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

/// Runs a real OPAQUE registration up to (but not including) `finish`,
/// returning what `register/finish` needs. Lets each test supply its own,
/// possibly-malicious `claims` value to that final call.
async fn register_start(app: &Router, email: &str, password: &[u8]) -> (String, Vec<u8>) {
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_register_start(&mut rng, password).unwrap();
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/register/start",
        json!({ "email": email, "opaque_message1": b64(&msg1) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "register/start: {body:?}");
    let registration_id = body["registration_id"].as_str().unwrap().to_string();
    let msg2 = URL_SAFE_NO_PAD
        .decode(body["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (msg3, _export_key) =
        client_register_finish(&mut rng, client_state, password, &msg2).unwrap();
    (registration_id, msg3)
}

/// The exploit, verbatim through the real HTTP `Router` - no shortcut
/// through `issue_credential` directly, since the bug lives in what the
/// unauthenticated JSON boundary was allowed to put into `claims` before it
/// ever reaches that function.
async fn attempt_register_finish_with_claims(
    app: &Router,
    email: &str,
    password: &[u8],
    claims: Value,
) -> (StatusCode, Value) {
    let (registration_id, msg3) = register_start(app, email, password).await;
    send(
        app,
        "POST",
        "/v1/auth/register/finish",
        json!({
            "registration_id": registration_id,
            "opaque_message3": b64(&msg3),
            "device_pk": b64(&random_device_pk()),
            "claims": claims,
        }),
    )
    .await
}

/// Registers a real account, logs in, and redeems a real recovery secret
/// with the given `claims` payload - factored out so P1's admin_id/jkt gap
/// (the original single recovery test only ever tried `role`+`admin_id`
/// together, never `jkt` alone, and never `admin_id` alone) can be closed
/// without duplicating the whole four-request setup three times.
async fn attempt_recovery_redeem_with_claims(
    app: &Router,
    email: &str,
    claims: Value,
) -> (StatusCode, Value) {
    let password = b"real-password";
    let (registration_id, msg3) = register_start(app, email, password).await;
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/register/finish",
        json!({
            "registration_id": registration_id,
            "opaque_message3": b64(&msg3),
            "device_pk": b64(&random_device_pk()),
            "claims": {},
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "setup registration: {body:?}");

    let mut rng = rand::rngs::OsRng;
    let (login_msg1, login_state) = client_login_start(&mut rng, password).unwrap();
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/login/start",
        json!({ "email": email, "opaque_message1": b64(&login_msg1) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login/start: {body:?}");
    let login_id = body["login_id"].as_str().unwrap().to_string();
    let login_msg2 = URL_SAFE_NO_PAD
        .decode(body["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (login_msg3, _session_key, _export_key) =
        client_login_finish(&mut rng, login_state, password, &login_msg2).unwrap();
    let dpop_key = SigningKey::from_bytes(&{
        let mut s = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut s);
        s
    });
    let proof = broauth_token::create_dpop_proof(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/login/finish",
    );
    let request = Request::builder()
        .method("POST")
        .uri("/v1/auth/login/finish")
        .header("content-type", "application/json")
        .header("DPoP", proof)
        .body(Body::from(
            serde_json::to_vec(&json!({
                "login_id": login_id,
                "opaque_message3": b64(&login_msg3),
            }))
            .unwrap(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "login/finish");
    let login_finish_bytes = response.into_body().collect().await.unwrap().to_bytes();
    let login_finish_body: Value = serde_json::from_slice(&login_finish_bytes).unwrap();
    let session_id = login_finish_body["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let recovery_proof = broauth_token::create_dpop_proof_with_ath(
        &dpop_key,
        "POST",
        "https://broauth.test/v1/auth/recovery/register",
        &session_id,
    );
    let request = Request::builder()
        .method("POST")
        .uri("/v1/auth/recovery/register")
        .header("DPoP", recovery_proof)
        .header("Authorization", format!("DPoP {session_id}"))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "recovery/register");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let recovery_body: Value = serde_json::from_slice(&bytes).unwrap();
    let recovery_secret = recovery_body["recovery_secret"].as_str().unwrap();

    send(
        app,
        "POST",
        "/v1/auth/recovery/redeem",
        json!({
            "email": email,
            "recovery_secret": recovery_secret,
            "device_pk": b64(&random_device_pk()),
            "claims": claims,
        }),
    )
    .await
}

#[sqlx::test]
async fn register_finish_rejects_self_issued_admin_role(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    // The exact exploit: an anonymous registrant asks for an admin-role
    // credential for a device key they generated and hold themselves.
    let (status, body) = attempt_register_finish_with_claims(
        &app,
        "attacker-role@example.com",
        b"attacker-password",
        json!({ "role": "admin", "admin_id": uuid::Uuid::new_v4().to_string() }),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a self-registered account must never be able to mint itself an admin-role \
         credential through the public registration endpoint: {body:?}"
    );
    assert_eq!(body["error_code"], "reserved_claim_key");
    Ok(())
}

#[sqlx::test]
async fn register_finish_rejects_self_issued_admin_id(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, body) = attempt_register_finish_with_claims(
        &app,
        "attacker-adminid@example.com",
        b"attacker-password",
        json!({ "admin_id": uuid::Uuid::new_v4().to_string() }),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert_eq!(body["error_code"], "reserved_claim_key");
    Ok(())
}

#[sqlx::test]
async fn register_finish_rejects_self_issued_jkt(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    // `jkt` is the field `AdminSession` cross-checks against the caller's
    // live DPoP proof - a self-supplied value here would let an attacker
    // pre-bind a forged admin credential to a key they already hold.
    let (status, body) = attempt_register_finish_with_claims(
        &app,
        "attacker-jkt@example.com",
        b"attacker-password",
        json!({ "jkt": "attacker-chosen-thumbprint" }),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert_eq!(body["error_code"], "reserved_claim_key");
    Ok(())
}

/// Regression guard: ordinary, non-reserved claims must keep working
/// exactly as before - this fix rejects `admin_id`/`jkt` outright and
/// `role: "admin"` specifically, not `claims` generally.
#[sqlx::test]
async fn register_finish_still_succeeds_with_ordinary_claims(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, body) = attempt_register_finish_with_claims(
        &app,
        "ordinary-user@example.com",
        b"a-fine-password",
        json!({ "display_name": "Ordinary User" }),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    assert_eq!(
        body["credential"]["claims"]["display_name"],
        "Ordinary User"
    );
    Ok(())
}

/// The exact convention every other test file in this crate already relies
/// on (`register_user`/`register_finish` helpers across `admin_tests.rs`,
/// `api_tests.rs`, `oidc_tests.rs`, `recovery_tests.rs`, `totp_tests.rs`,
/// `cross_instance_tests.rs`) - `role` is a normal, caller-set claim for
/// ordinary accounts, and only the specific value `"admin"` is reserved,
/// not the key itself. Discovered as a real regression this fix's first
/// version caused (it rejected the `role` key outright) before this test
/// existed - see docs/DESIGN_DELTA.md's coordinator-authorization-review
/// entry for the corrected scope.
#[sqlx::test]
async fn register_finish_still_succeeds_with_non_admin_role_claim(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, body) = attempt_register_finish_with_claims(
        &app,
        "ordinary-role-user@example.com",
        b"a-fine-password",
        json!({ "role": "user" }),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    assert_eq!(body["credential"]["claims"]["role"], "user");
    Ok(())
}

/// Same exploit, same fix, the other public credential-issuance path:
/// `recovery/redeem` shares `claims_as_map` with `register/finish`, so a
/// legitimate account holder recovering their own account (or anyone who
/// obtains a recovery secret) must be equally unable to self-escalate.
#[sqlx::test]
async fn recovery_redeem_rejects_self_issued_admin_role(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, body) = attempt_recovery_redeem_with_claims(
        &app,
        "recovery-attacker@example.com",
        json!({ "role": "admin", "admin_id": uuid::Uuid::new_v4().to_string() }),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert_eq!(body["error_code"], "reserved_claim_key");
    Ok(())
}

/// P1 gap closed (release-gate re-verification pass): `register_finish` has
/// three separate reject-tests (`admin_role`, `admin_id`, `jkt`), but
/// `recovery_redeem` only ever had one, combining `role`+`admin_id` in a
/// single test and never trying `admin_id` alone or `jkt` at all - even
/// though both call sites share the identical `claims_as_map` function.
/// Since the same function is reachable through both paths, an
/// `admin_id`-alone or `jkt`-alone injection through this second path was
/// asserted to be safe only by analogy, not proven directly. This test
/// proves it directly.
#[sqlx::test]
async fn recovery_redeem_rejects_self_issued_admin_id(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, body) = attempt_recovery_redeem_with_claims(
        &app,
        "recovery-attacker-adminid@example.com",
        json!({ "admin_id": uuid::Uuid::new_v4().to_string() }),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert_eq!(body["error_code"], "reserved_claim_key");
    Ok(())
}

/// See `recovery_redeem_rejects_self_issued_admin_id` - the same gap,
/// closed for `jkt`: pre-binding a self-issued admin credential to a key
/// the attacker already holds, via the recovery path specifically.
#[sqlx::test]
async fn recovery_redeem_rejects_self_issued_jkt(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let (status, body) = attempt_recovery_redeem_with_claims(
        &app,
        "recovery-attacker-jkt@example.com",
        json!({ "jkt": "attacker-chosen-thumbprint" }),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert_eq!(body["error_code"], "reserved_claim_key");
    Ok(())
}
