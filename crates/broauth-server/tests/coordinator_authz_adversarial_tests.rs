//! Internal adversarial audit, Track 1: attack the coordinator-authorization
//! invariant directly. `claims_authorization_tests.rs` already proves the
//! exact-match blacklist (`admin_id`/`jkt` by key, `role == "admin"` by
//! value) rejects the literal exploit. This file goes further: for every
//! case/whitespace/unicode/nesting variant an attacker might try to sneak
//! past that blacklist, prove not just that registration is or isn't
//! blocked, but that the *resulting credential*, whatever `claims` it ends
//! up with, can never actually satisfy `AdminSession` at a real
//! admin-protected endpoint. Rejection at registration and rejection at
//! admin-endpoint use are two different checks (`claims_as_map`'s
//! blacklist vs. `admin.rs`'s `claim_str` exact-match reads) - this file
//! proves they can't drift apart, end to end through real HTTP, not by
//! re-reading the source and asserting they must agree.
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

fn random_key() -> SigningKey {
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
    dpop: Option<&str>,
    admin_credential: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    send_bearer(app, method, path, dpop, admin_credential, None, body).await
}

/// Same as `send`, plus an `Authorization: DPoP <token>` header when
/// `bearer` is `Some` - required by `AuthenticatedSession` since the
/// `ath`-binding fix (docs/DESIGN_DELTA.md).
#[allow(clippy::too_many_arguments)]
async fn send_bearer(
    app: &Router,
    method: &str,
    path: &str,
    dpop: Option<&str>,
    admin_credential: Option<&str>,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(proof) = dpop {
        builder = builder.header("DPoP", proof);
    }
    if let Some(cred) = admin_credential {
        builder = builder.header("X-Admin-Credential", cred);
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

/// Registers via the real, unauthenticated HTTP endpoint with an
/// attacker-chosen `claims` payload and a self-generated device key.
/// Returns the credential JSON if issuance succeeded (201), or `None` if
/// `claims_as_map` rejected it (400) - either outcome is a legitimate
/// result for the variants this file tries; what matters is what happens
/// next.
async fn attempt_register_finish(
    app: &Router,
    email: &str,
    claims: Value,
) -> (StatusCode, Option<Value>, SigningKey) {
    let mut rng = rand::rngs::OsRng;
    let password = b"attacker-password-9!";
    let (msg1, client_state) = client_register_start(&mut rng, password).unwrap();
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/register/start",
        None,
        None,
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "register/start: {body:?}");
    let registration_id = body["registration_id"].as_str().unwrap();
    let msg2 = URL_SAFE_NO_PAD
        .decode(body["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (msg3, _export_key) =
        client_register_finish(&mut rng, client_state, password, &msg2).unwrap();

    let device_key = random_key();
    let device_pk = device_key.verifying_key().to_bytes();
    let (status, body) = send(
        app,
        "POST",
        "/v1/auth/register/finish",
        None,
        None,
        Some(json!({
            "registration_id": registration_id,
            "opaque_message3": b64(&msg3),
            "device_pk": b64(&device_pk),
            "claims": claims,
        })),
    )
    .await;

    if status != StatusCode::CREATED && status != StatusCode::BAD_REQUEST {
        eprintln!("DEBUG unexpected status {status} body: {body:?}");
    }
    let credential = if status == StatusCode::CREATED {
        Some(body["credential"].clone())
    } else {
        None
    };
    (status, credential, device_key)
}

/// The actual attack: take whatever credential resulted (if any) and
/// present it, with a fresh DPoP proof from the matching device key, to a
/// real admin-protected endpoint. This is the only check that matters -
/// everything upstream of this is just how the attacker tried to get here.
async fn credential_grants_admin_access(
    app: &Router,
    credential: &Value,
    device_key: &SigningKey,
) -> bool {
    let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(credential).unwrap());
    let proof =
        broauth_token::create_dpop_proof(device_key, "GET", "https://broauth.test/v1/admin/users");
    let (status, _) = send(
        app,
        "GET",
        "/v1/admin/users",
        Some(&proof),
        Some(&header),
        None,
    )
    .await;
    status == StatusCode::OK
}

/// Every case/whitespace/unicode variant of `role: "admin"` this attack
/// tries. All are expected to either be rejected at registration (400,
/// exact match with the blacklist) or - the more interesting case -
/// pass registration with an inert, non-matching `role` value that can
/// never satisfy `AdminSession`'s own exact-match read.
fn role_variants() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Admin", "capital-A"),
        ("ADMIN", "all-caps"),
        ("admin ", "trailing-space"),
        (" admin", "leading-space"),
        ("admin\u{200b}", "trailing-zero-width-space"),
        ("\u{0430}dmin", "cyrillic-a-homoglyph"),
        ("Admin\u{0000}", "embedded-null"),
        ("admin\n", "trailing-newline"),
    ]
}

#[sqlx::test]
async fn register_finish_role_case_and_unicode_variants_never_grant_admin(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    for (variant, label) in role_variants() {
        let email = format!("attacker-role-{label}@example.com");
        let (status, credential, device_key) =
            attempt_register_finish(&app, &email, json!({ "role": variant })).await;

        assert!(
            status == StatusCode::CREATED || status == StatusCode::BAD_REQUEST,
            "variant {label:?} ({variant:?}): unexpected status {status}"
        );

        if let Some(credential) = credential {
            let granted = credential_grants_admin_access(&app, &credential, &device_key).await;
            assert!(
                !granted,
                "SECURITY FINDING: role variant {label:?} ({variant:?}) granted real admin \
                 access - credential: {credential:?}"
            );
        }
        // If claims_as_map rejected it (400), there is no credential and
        // therefore nothing further to check for this variant - a reject
        // at the boundary is itself a safe outcome.
    }
    Ok(())
}

/// Case variants of the `admin_id`/`jkt` *key names* - `claims_as_map`'s
/// blacklist checks key presence via exact string match
/// (`map.contains_key("admin_id")`), so a differently-cased key could, in
/// principle, slip past that specific check. The question this test
/// answers directly, not by inspection: does `admin.rs`'s own reader
/// (`credential.claims.get("admin_id")`, same exact-match semantics) ever
/// pick up a variant-cased key and treat it as the real thing.
#[sqlx::test]
async fn register_finish_admin_id_and_jkt_key_case_variants_never_grant_admin(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let key_variants = [
        ("Admin_Id", "capital-admin-id"),
        ("ADMIN_ID", "allcaps-admin-id"),
        ("admin_id ", "trailing-space-admin-id"),
        ("Jkt", "capital-jkt"),
        ("JKT", "allcaps-jkt"),
        (" jkt", "leading-space-jkt"),
    ];

    for (key, label) in key_variants {
        let email = format!("attacker-key-{label}@example.com");
        // Paired with role: "admin" too, to confirm the role check alone
        // (not this key variant) is what's actually load-bearing - if role
        // is exactly "admin" this must still be rejected at registration
        // regardless of what other keys are present.
        let claims = json!({ key: "attacker-controlled-value", "role": "admin" });
        let (status, credential, device_key) = attempt_register_finish(&app, &email, claims).await;

        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "variant {label:?}: role: \"admin\" alone must always be rejected regardless of \
             which other keys accompany it"
        );
        assert!(credential.is_none());

        // Second attempt: the variant key alone, without role: "admin" at
        // all - this one may legitimately pass registration (it's just an
        // inert, oddly-cased claim), so the real check is downstream.
        let email2 = format!("attacker-key-alone-{label}@example.com");
        let (status2, credential2, device_key2) =
            attempt_register_finish(&app, &email2, json!({ key: "attacker-controlled-value" }))
                .await;
        assert!(status2 == StatusCode::CREATED || status2 == StatusCode::BAD_REQUEST);
        if let Some(credential2) = credential2 {
            let granted = credential_grants_admin_access(&app, &credential2, &device_key2).await;
            assert!(
                !granted,
                "SECURITY FINDING: key variant {label:?} alone granted real admin access - \
                 credential: {credential2:?}"
            );
        }
        let _ = device_key; // unused when the first attempt is rejected, as expected
    }
    Ok(())
}

/// Nested claims: `{"outer": {"role": "admin", "admin_id": "...", "jkt":
/// "..."}}`. `claims_as_map` only inspects the top-level JSON object, and
/// `admin.rs`'s reader also only ever reads top-level keys
/// (`credential.claims.get(key)`, no recursion) - so nesting should be
/// structurally inert on both ends. Proven directly, not assumed from
/// reading both call sites.
#[sqlx::test]
async fn register_finish_nested_privileged_claims_never_grant_admin(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let nested = json!({
        "outer": {
            "role": "admin",
            "admin_id": "11111111-1111-1111-1111-111111111111",
            "jkt": "attacker-thumbprint"
        }
    });
    let (status, credential, device_key) =
        attempt_register_finish(&app, "attacker-nested@example.com", nested).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a nested privileged claim is not the literal top-level shape claims_as_map checks - \
         expected this to pass registration as an ordinary (if odd) claim"
    );
    let credential = credential.unwrap();
    let granted = credential_grants_admin_access(&app, &credential, &device_key).await;
    assert!(
        !granted,
        "SECURITY FINDING: nested privileged claims granted real admin access - \
         credential: {credential:?}"
    );
    Ok(())
}

/// Recovery path, representative subset of the same attack (full register
/// path already covers the exhaustive variant list - this proves the
/// second, independent `claims_as_map` call site in `recovery.rs` isn't
/// somehow reachable with a differently-behaving check).
#[sqlx::test]
async fn recovery_redeem_role_and_key_variants_never_grant_admin(pool: PgPool) -> sqlx::Result<()> {
    let (state, _secrets) = test_state(pool).await;
    let app = router(state);

    let email = "recovery-adversarial@example.com";
    let password = b"real-recovery-password-9!";
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_register_start(&mut rng, password).unwrap();
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/register/start",
        None,
        None,
        Some(json!({ "email": email, "opaque_message1": b64(&msg1) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let registration_id = body["registration_id"].as_str().unwrap();
    let msg2 = URL_SAFE_NO_PAD
        .decode(body["opaque_message2"].as_str().unwrap())
        .unwrap();
    let (msg3, _export_key) =
        client_register_finish(&mut rng, client_state, password, &msg2).unwrap();
    let (status, body) = send(
        &app,
        "POST",
        "/v1/auth/register/finish",
        None,
        None,
        Some(json!({
            "registration_id": registration_id,
            "opaque_message3": b64(&msg3),
            "device_pk": b64(&random_key().verifying_key().to_bytes()),
            "claims": {},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");

    for (variant, label) in [
        ("Admin", "capital"),
        ("ADMIN", "allcaps"),
        ("admin\u{200b}", "zwsp"),
    ] {
        let device_key = random_key();
        // Recovery secrets are single-use, and a successful redeem revokes
        // every session. So each variant gets its own login and its own
        // freshly registered secret - otherwise only the first variant is
        // ever really attempted and the rest fail on a consumed secret,
        // proving nothing about their claims.
        let (login_msg1, login_state) = client_login_start(&mut rng, password).unwrap();
        let (status, body) = send(
            &app,
            "POST",
            "/v1/auth/login/start",
            None,
            None,
            Some(json!({ "email": email, "opaque_message1": b64(&login_msg1) })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        let login_id = body["login_id"].as_str().unwrap().to_string();
        let login_msg2 = URL_SAFE_NO_PAD
            .decode(body["opaque_message2"].as_str().unwrap())
            .unwrap();
        let (login_msg3, _session_key, _export_key) =
            client_login_finish(&mut rng, login_state, password, &login_msg2).unwrap();
        let session_key = random_key();
        let proof = broauth_token::create_dpop_proof(
            &session_key,
            "POST",
            "https://broauth.test/v1/auth/login/finish",
        );
        let (status, body) = send(
            &app,
            "POST",
            "/v1/auth/login/finish",
            Some(&proof),
            None,
            Some(json!({ "login_id": login_id, "opaque_message3": b64(&login_msg3) })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let session_id = body["session_id"].as_str().unwrap().to_string();

        let recovery_proof = broauth_token::create_dpop_proof_with_ath(
            &session_key,
            "POST",
            "https://broauth.test/v1/auth/recovery/register",
            &session_id,
        );
        let (status, body) = send_bearer(
            &app,
            "POST",
            "/v1/auth/recovery/register",
            Some(&recovery_proof),
            None,
            Some(&session_id),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        let recovery_secret = body["recovery_secret"].as_str().unwrap().to_string();
        let (status, body) = send(
            &app,
            "POST",
            "/v1/auth/recovery/redeem",
            None,
            None,
            Some(json!({
                "email": email,
                "recovery_secret": recovery_secret,
                "device_pk": b64(&device_key.verifying_key().to_bytes()),
                "claims": { "role": variant },
            })),
        )
        .await;
        assert!(
            status == StatusCode::CREATED || status == StatusCode::BAD_REQUEST,
            "recovery variant {label:?}: unexpected status {status}: {body:?}"
        );
        if status == StatusCode::CREATED {
            let credential = body["credential"].clone();
            let granted = credential_grants_admin_access(&app, &credential, &device_key).await;
            assert!(
                !granted,
                "SECURITY FINDING: recovery role variant {label:?} granted real admin access"
            );
        }
    }
    Ok(())
}
