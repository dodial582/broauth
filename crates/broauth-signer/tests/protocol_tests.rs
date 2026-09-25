//! Real HTTP-layer integration tests: separate `Router` + `SignerState`
//! pairs (one per simulated signer) driven via `tower::ServiceExt::oneshot`,
//! proving the wire protocol (JSON shapes, base64 framing, DKG state
//! machine transitions, auth checks) round-trips correctly, on top of
//! `broauth-frost`'s own `dkg_tests.rs` already proving the underlying
//! cryptographic ceremony is correct. Real separate *OS processes* (what
//! the deployment actually looks like) are verified once, end to end,
//! against the real coordinator - see `broauth-server`'s own signer
//! orchestration tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_frost::Identifier;
use broauth_signer::state::SignerState;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const MAX_SIGNERS: u16 = 5;
const MIN_SIGNERS: u16 = 3;
const BEARER_TOKEN: &str = "test-bearer-token";

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
fn unb64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
}

struct TempDir(std::path::PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn new_signer(identifier: Identifier, num: u16) -> (Router, TempDir) {
    let _ = num;
    let dir = TempDir(std::env::temp_dir().join(format!("broauth-signer-test-{}", Uuid::new_v4())));
    let state = Arc::new(SignerState::new(
        identifier,
        MAX_SIGNERS,
        MIN_SIGNERS,
        BEARER_TOKEN.to_string(),
        dir.0.clone(),
        None,
        None,
        age::x25519::Identity::generate(),
    ));
    (broauth_signer::routes::router(state), dir)
}

async fn get_json(app: &Router, path: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("GET")
        .uri(path)
        .header("authorization", format!("Bearer {BEARER_TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json_body: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            panic!(
                "non-JSON response, status {status}: {e}: {:?}",
                String::from_utf8_lossy(&bytes)
            )
        })
    };
    (status, json_body)
}

async fn post_json(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {BEARER_TOKEN}"))
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json_body: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            panic!(
                "non-JSON response, status {status}: {e}: {:?}",
                String::from_utf8_lossy(&bytes)
            )
        })
    };
    (status, json_body)
}

struct DkgResult {
    apps: Vec<(Identifier, Router)>,
    public_key_package: broauth_frost::PublicKeyPackage,
    _dirs: Vec<TempDir>,
}

/// Drives the full 3-round DKG ceremony across `MAX_SIGNERS` in-process
/// signer apps via real HTTP requests (`tower::oneshot`), simulating
/// exactly what `broauth-server`'s real coordinator will do over a real
/// network - working with real, typed `BTreeMap<Identifier, _>` maps
/// throughout and letting `serde_json` handle `Identifier`'s actual wire
/// encoding, the same way a real coordinator would (not a hand-rolled
/// decimal-string key, which `Identifier`'s own `Deserialize` impl does
/// not accept - confirmed by a real 422 an earlier version of this test
/// hit).
async fn run_dkg_over_http() -> DkgResult {
    let ids: Vec<Identifier> = (1..=MAX_SIGNERS)
        .map(|i| Identifier::try_from(i).unwrap())
        .collect();
    let mut apps = Vec::new();
    let mut dirs = Vec::new();
    for (i, &id) in ids.iter().enumerate() {
        let (app, dir) = new_signer(id, i as u16 + 1);
        apps.push((id, app));
        dirs.push(dir);
    }

    let mut transport_keys: BTreeMap<Identifier, String> = BTreeMap::new();
    for (id, app) in &apps {
        let (status, body) = get_json(app, "/dkg/transport-key").await;
        assert_eq!(status, StatusCode::OK, "transport-key {id:?}: {body:?}");
        transport_keys.insert(*id, body["age_public_key"].as_str().unwrap().to_string());
    }

    let mut round1_packages: BTreeMap<Identifier, String> = BTreeMap::new();
    for (id, app) in &apps {
        let (status, body) = post_json(app, "/dkg/round1", json!({})).await;
        assert_eq!(status, StatusCode::OK, "round1 {id:?}: {body:?}");
        round1_packages.insert(*id, body["package"].as_str().unwrap().to_string());
    }

    let mut round2_outgoing: BTreeMap<Identifier, BTreeMap<Identifier, String>> = BTreeMap::new();
    for (id, app) in &apps {
        let others: BTreeMap<Identifier, String> = round1_packages
            .iter()
            .filter(|(other, _)| **other != *id)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let other_transport_keys: BTreeMap<Identifier, String> = transport_keys
            .iter()
            .filter(|(other, _)| **other != *id)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let (status, body) = post_json(
            app,
            "/dkg/round2",
            json!({ "round1_packages": others, "recipient_transport_keys": other_transport_keys }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "round2 {id:?}: {body:?}");
        let outgoing: BTreeMap<Identifier, String> =
            serde_json::from_value(body["round2_packages"].clone()).unwrap();
        round2_outgoing.insert(*id, outgoing);
    }

    let mut public_key_package: Option<broauth_frost::PublicKeyPackage> = None;
    for (id, app) in &apps {
        let received: BTreeMap<Identifier, String> = round2_outgoing
            .iter()
            .filter(|(sender, _)| **sender != *id)
            .map(|(sender, outgoing)| (*sender, outgoing.get(id).unwrap().clone()))
            .collect();
        let others: BTreeMap<Identifier, String> = round1_packages
            .iter()
            .filter(|(other, _)| **other != *id)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let (status, body) = post_json(
            app,
            "/dkg/round3",
            json!({ "round1_packages": others, "round2_packages": received }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "round3 {id:?}: {body:?}");
        let pkp_bytes = unb64(body["public_key_package"].as_str().unwrap());
        let pkp = broauth_frost::PublicKeyPackage::deserialize(&pkp_bytes).unwrap();
        if let Some(existing) = &public_key_package {
            assert_eq!(
                pkp.verifying_key().serialize().unwrap(),
                existing.verifying_key().serialize().unwrap(),
                "every signer must derive the identical group public key from a real DKG run"
            );
        } else {
            public_key_package = Some(pkp);
        }
    }

    DkgResult {
        apps,
        public_key_package: public_key_package.unwrap(),
        _dirs: dirs,
    }
}

#[tokio::test]
async fn dkg_over_http_gives_every_signer_the_same_public_key() {
    let _result = run_dkg_over_http().await;
}

#[tokio::test]
async fn signing_ceremony_over_http_produces_a_verifiable_signature() {
    let result = run_dkg_over_http().await;
    let ceremony_id = Uuid::new_v4();
    let message = b"issue a real credential via the real signer HTTP protocol";

    let participants = &result.apps[..MIN_SIGNERS as usize];

    let mut commitments: BTreeMap<Identifier, broauth_frost::SigningCommitments> = BTreeMap::new();
    for (id, app) in participants {
        let (status, body) =
            post_json(app, "/sign/round1", json!({ "ceremony_id": ceremony_id })).await;
        assert_eq!(status, StatusCode::OK, "sign round1 {id:?}: {body:?}");
        let commitment_bytes = unb64(body["commitments"].as_str().unwrap());
        commitments.insert(
            *id,
            broauth_frost::SigningCommitments::deserialize(&commitment_bytes).unwrap(),
        );
    }

    let (duplicate_status, duplicate_body) = post_json(
        &participants[0].1,
        "/sign/round1",
        json!({ "ceremony_id": ceremony_id }),
    )
    .await;
    assert_eq!(
        duplicate_status,
        StatusCode::CONFLICT,
        "duplicate round 1 must preserve the original pending commitment: {duplicate_body:?}"
    );
    assert_eq!(duplicate_body["error"], "duplicate_ceremony");

    let signing_package = broauth_frost::SigningPackage::new(commitments, message);
    let signing_package_b64 = b64(&signing_package.serialize().unwrap());

    let mut shares: BTreeMap<Identifier, broauth_frost::SignatureShare> = BTreeMap::new();
    for (id, app) in participants {
        let (status, body) = post_json(
            app,
            "/sign/round2",
            json!({ "ceremony_id": ceremony_id, "signing_package": signing_package_b64 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "sign round2 {id:?}: {body:?}");
        let share_bytes = unb64(body["signature_share"].as_str().unwrap());
        shares.insert(
            *id,
            broauth_frost::SignatureShare::deserialize(&share_bytes).unwrap(),
        );
    }

    let signature =
        broauth_frost::aggregate(&signing_package, &shares, &result.public_key_package).unwrap();
    assert!(
        result
            .public_key_package
            .verifying_key()
            .verify(message, &signature)
            .is_ok(),
        "aggregated signature must verify against the DKG-derived group public key"
    );
}

#[tokio::test]
async fn dkg_round1_is_rejected_without_a_valid_bearer_token() {
    let id = Identifier::try_from(1u16).unwrap();
    let (app, _dir) = new_signer(id, 1);
    let request = Request::builder()
        .method("POST")
        .uri("/dkg/round1")
        .header("content-type", "application/json")
        .header("authorization", "Bearer the-wrong-token")
        .body(Body::from(serde_json::to_vec(&json!({})).unwrap()))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sign_round1_is_rejected_before_dkg_completes() {
    let id = Identifier::try_from(1u16).unwrap();
    let (app, _dir) = new_signer(id, 1);
    let (status, body) = post_json(
        &app,
        "/sign/round1",
        json!({ "ceremony_id": Uuid::new_v4() }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body:?}");
}
