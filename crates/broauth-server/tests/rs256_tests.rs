//! Release blocker B4: RS256 id_token signing mode. Confirms both modes
//! produce genuinely verifiable tokens, confirms they are not
//! interchangeable (an RS256 token must not verify against the FROST
//! group key and vice versa), confirms the at-rest encryption round-trip
//! for the RSA key itself, and confirms `/.well-known/jwks.json` and
//! `/.well-known/openid-configuration` only advertise RS256 when it is
//! actually configured. See `rsa_signing`'s own module doc comment for
//! this feature's exact, deliberately narrow scope (and for why this is
//! built on `aws-lc-rs`, not the `rsa` crate `cargo deny check` correctly
//! rejected).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self, KeyPair as _, RsaKeyPair, UnparsedPublicKey};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_frost::GroupPublicKey;
use broauth_server::id_token::build_id_token;
use broauth_server::routes::router_without_rate_limits as router;
use broauth_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

mod common;

fn unb64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
}

fn split_jwt(token: &str) -> (String, Vec<u8>) {
    let (signing_input, sig_b64) = token
        .rsplit_once('.')
        .expect("compact JWT has a signature part");
    (signing_input.to_string(), unb64(sig_b64))
}

async fn test_state(
    pool: PgPool,
    rsa_signing_key: Option<RsaKeyPair>,
) -> (AppState, common::SignerGuard) {
    let (mut issuer, http_client, signers) = common::spawn_test_issuer().await;
    issuer.rsa_signing_key = rsa_signing_key;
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

async fn get_json(app: &Router, path: &str) -> Value {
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
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

/// EdDSA path is exactly what it always was: `rsa_signing_key: None` (the
/// default `IssuerConfig` for any deployment that never sets
/// `BROAUTH_SIGNING_ALG=RS256`), signed via the real FROST ceremony,
/// verifies against the real DKG group key.
#[sqlx::test]
async fn eddsa_mode_id_token_verifies_against_the_real_frost_group_key(
    pool: PgPool,
) -> sqlx::Result<()> {
    let (state, _signers) = test_state(pool, None).await;
    let token = build_id_token(
        &state.issuer,
        &state.http_client,
        &state.issuer_url,
        Uuid::new_v4(),
        "test-client",
        None,
    )
    .await
    .expect("EdDSA id_token issuance must still work");

    let (signing_input, sig_bytes) = split_jwt(&token);
    let header: Value =
        serde_json::from_slice(&unb64(signing_input.split('.').next().unwrap())).unwrap();
    assert_eq!(header["alg"], "EdDSA");

    let group_key = GroupPublicKey::from_public_key_package(&state.issuer.frost_public_key_package);
    let signature =
        broauth_frost::Signature::deserialize(&sig_bytes).expect("valid FROST signature bytes");
    group_key
        .verify(signing_input.as_bytes(), &signature)
        .expect("EdDSA id_token must verify against the real FROST group key");

    Ok(())
}

/// RS256 mode is additive: the *same* issuer, with `rsa_signing_key: Some(..)`
/// set (as `config::load` would when `BROAUTH_SIGNING_ALG=RS256`),
/// produces an id_token signed with RS256 that verifies against the RSA
/// public key - and, just as importantly, does **not** verify against the
/// FROST group key, proving the two signing paths are genuinely distinct
/// key material, not the same signature reinterpreted.
#[sqlx::test]
async fn rs256_mode_id_token_verifies_against_rsa_key_and_not_against_frost(
    pool: PgPool,
) -> sqlx::Result<()> {
    let rsa_key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    // `RsaKeyPair` holds a raw key handle and is not `Clone` - extract the
    // public key's DER bytes (RFC 8017 `RSAPublicKey`) before moving the
    // private key into the issuer, so verification below needs no second
    // instance of the private key at all.
    let public_key_der = rsa_key.public_key().as_ref().to_vec();
    let (state, _signers) = test_state(pool, Some(rsa_key)).await;

    let token = build_id_token(
        &state.issuer,
        &state.http_client,
        &state.issuer_url,
        Uuid::new_v4(),
        "test-client",
        Some("real-nonce"),
    )
    .await
    .expect("RS256 id_token issuance must work");

    let (signing_input, sig_bytes) = split_jwt(&token);
    let header: Value =
        serde_json::from_slice(&unb64(signing_input.split('.').next().unwrap())).unwrap();
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["kid"], "rsa-1");
    let payload: Value =
        serde_json::from_slice(&unb64(signing_input.split('.').nth(1).unwrap())).unwrap();
    assert_eq!(payload["nonce"], "real-nonce");

    let verifying_key =
        UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, &public_key_der);
    verifying_key
        .verify(signing_input.as_bytes(), &sig_bytes)
        .expect("RS256 id_token must verify against its own RSA public key");

    // Cross-check: this signature must NOT verify against the FROST group
    // key - the two signing paths are genuinely distinct key material.
    let group_key = GroupPublicKey::from_public_key_package(&state.issuer.frost_public_key_package);
    let as_frost_signature = broauth_frost::Signature::deserialize(&sig_bytes);
    let cross_verifies = as_frost_signature
        .map(|sig| group_key.verify(signing_input.as_bytes(), &sig).is_ok())
        .unwrap_or(false);
    assert!(
        !cross_verifies,
        "an RS256 signature must never also verify against the FROST group key"
    );

    Ok(())
}

/// `rsa_signing::load_or_generate`'s actual at-rest behavior: first call
/// generates and age-encrypts a fresh key; a second call against the same
/// `secrets_dir`/identity loads and decrypts the *same* key, not a new
/// one, the same round-trip guarantee `config::load`'s OPAQUE config path
/// already has, now proven for this new file too. Compared by public key
/// DER bytes (not private-key bytes) since that's all `RsaKeyPair`
/// exposes - sufficient to prove it's the same key pair, not a fresh one.
#[test]
fn rsa_signing_key_persists_and_reloads_identical_across_restarts() {
    let dir = std::env::temp_dir().join(format!("broauth-rs256-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let identity = age::x25519::Identity::generate();

    let first = broauth_server::rsa_signing::load_or_generate(&dir, &identity).unwrap();
    let second = broauth_server::rsa_signing::load_or_generate(&dir, &identity).unwrap();

    assert_eq!(
        first.public_key().as_ref(),
        second.public_key().as_ref(),
        "second load must reload the exact same persisted key, not generate a new one"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// Coordinators started together against one fresh secrets volume must all
/// sign with the ONE persisted RS256 key. If each generates and writes its
/// own, id_tokens signed by every replica but the last writer stop
/// verifying against JWKS as soon as it is served from the persisted key.
#[test]
fn concurrent_first_starts_all_use_the_one_persisted_rsa_key() {
    for round in 0..5 {
        let dir = std::env::temp_dir().join(format!("broauth-rs256-race-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let identity = Arc::new(age::x25519::Identity::generate());
        let start = Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let dir = dir.clone();
                let identity = Arc::clone(&identity);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    broauth_server::rsa_signing::load_or_generate(&dir, &identity)
                        .map(|key| key.public_key().as_ref().to_vec())
                })
            })
            .collect();
        let keys: Vec<_> = handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap()
                    .unwrap_or_else(|e| panic!("round {round}: a concurrent load failed: {e}"))
            })
            .collect();
        let persisted = broauth_server::rsa_signing::load_or_generate(&dir, &identity).unwrap();
        let diverged = keys
            .iter()
            .filter(|key| key.as_slice() != persisted.public_key().as_ref())
            .count();
        assert_eq!(
            diverged, 0,
            "round {round}: {diverged} of 8 concurrent coordinators hold an RS256 key that is not \
             the persisted one"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// An existing RS256 key that cannot be read must stop startup, not be
/// silently replaced by a fresh key (which would invalidate every id_token
/// already issued and change the key relying parties have cached).
#[test]
fn unreadable_existing_rsa_key_refuses_to_start_and_is_not_replaced() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("broauth-rs256-unreadable-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let identity = age::x25519::Identity::generate();
    let original = broauth_server::rsa_signing::load_or_generate(&dir, &identity)
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();

    let path = dir.join("rsa-signing-key.age");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o200)).unwrap();
    assert!(
        std::fs::read(&path).is_err(),
        "precondition: a 0200 file must be unreadable to this process (are the tests running as root?)"
    );

    let result = broauth_server::rsa_signing::load_or_generate(&dir, &identity);

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let after = broauth_server::rsa_signing::load_or_generate(&dir, &identity)
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();
    assert!(
        result.is_err(),
        "an existing but unreadable RS256 key must refuse startup, not be regenerated"
    );
    assert_eq!(
        after, original,
        "the persisted RS256 key was replaced by a freshly generated one"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// `/.well-known/jwks.json` and `/.well-known/openid-configuration` only
/// advertise RS256 when it is actually configured - proven by hitting the
/// real router twice, once per mode, not asserted from reading the
/// handler code alone.
#[sqlx::test]
async fn jwks_and_discovery_advertise_rs256_only_when_configured(pool: PgPool) -> sqlx::Result<()> {
    let (eddsa_state, _s1) = test_state(pool.clone(), None).await;
    let eddsa_app = router(eddsa_state);
    let jwks = get_json(&eddsa_app, "/.well-known/jwks.json").await;
    assert_eq!(
        jwks["keys"].as_array().unwrap().len(),
        1,
        "EdDSA-only mode: exactly one key"
    );
    let discovery = get_json(&eddsa_app, "/.well-known/openid-configuration").await;
    assert_eq!(
        discovery["id_token_signing_alg_values_supported"],
        serde_json::json!(["EdDSA"])
    );

    let rsa_key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let (rsa_state, _s2) = test_state(pool, Some(rsa_key)).await;
    let rsa_app = router(rsa_state);
    let jwks = get_json(&rsa_app, "/.well-known/jwks.json").await;
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(
        keys.len(),
        2,
        "RS256 mode: FROST key plus RSA key, additive"
    );
    assert!(
        keys.iter()
            .any(|k| k["kty"] == "RSA" && k["alg"] == "RS256" && k["kid"] == "rsa-1")
    );
    assert!(keys.iter().any(|k| k["kty"] == "OKP"));
    let discovery = get_json(&rsa_app, "/.well-known/openid-configuration").await;
    assert_eq!(
        discovery["id_token_signing_alg_values_supported"],
        serde_json::json!(["EdDSA", "RS256"])
    );

    Ok(())
}
