//! Byzantine-signer test: the mirror image of the residual coordinator
//! capability `docs/AUDIT_NOTES.md` documents (a compromised coordinator
//! can *request* signatures from honest signers but cannot forge one
//! alone). This test proves the other direction matters just as much - a
//! single dishonest or compromised *signer* cannot get a bad signature
//! share past the coordinator. `broauth_frost::aggregate` (a thin wrapper
//! over `frost_ed25519::aggregate`) verifies each individual share against
//! its signer's own public verification share - derived from the real,
//! DKG-produced `PublicKeyPackage` - before ever combining them into a
//! group signature. This test builds a real group via real DKG with two
//! genuinely honest signers, then swaps one signer's endpoint for a
//! malicious stand-in *after* DKG has completed (the realistic scenario:
//! post-DKG compromise, not a signer that was already dishonest during
//! keygen) and confirms the coordinator's `issue_credential` call fails
//! outright rather than producing any signature at all - correct or not.
//!
//! `#[ignore]`d for the same reason `e2e_real_processes.rs` is: it binds
//! real ports and runs real Tokio-hosted HTTP servers standing in for
//! signer processes, heavier than routine `cargo test --workspace` wants
//! on every invocation. Run explicitly:
//! `cargo test --test byzantine_signer_tests -- --ignored --nocapture`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_frost::{Identifier, KeyPackage, SigningNonces, SigningPackage};
use broauth_server::config::IssuerConfig;
use broauth_server::credential::issue_credential;
use broauth_server::frost_config::SignerPeer;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

mod common;

const MAX_SIGNERS: u16 = 2;
const MIN_SIGNERS: u16 = 2;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
fn unb64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
}

#[derive(Deserialize)]
struct SignRound1Body {
    ceremony_id: Uuid,
}
#[derive(Serialize)]
struct SignRound1Reply {
    commitments: String,
}
#[derive(Deserialize)]
struct SignRound2Body {
    ceremony_id: Uuid,
    signing_package: String,
}
#[derive(Serialize)]
struct SignRound2Reply {
    signature_share: String,
}

/// Stands in for a compromised (or simply broken) signer process: holds a
/// real, well-formed `KeyPackage` - but one that belongs to a completely
/// unrelated, throwaway FROST group, never to the real group the
/// coordinator's `PublicKeyPackage` was actually derived for. It runs the
/// real, honest `round1_commit`/`round2_sign` functions correctly against
/// this wrong key - the point isn't a buggy signer, it's a signer that
/// genuinely doesn't hold the real share it claims to.
struct MaliciousSignerState {
    bogus_key_package: KeyPackage,
    nonces: Mutex<HashMap<Uuid, SigningNonces>>,
}

async fn malicious_round1(
    State(state): State<Arc<MaliciousSignerState>>,
    Json(req): Json<SignRound1Body>,
) -> Json<SignRound1Reply> {
    let (nonces, commitments) =
        broauth_frost::round1_commit(&state.bogus_key_package, &mut rand::rngs::OsRng);
    let bytes = commitments.serialize().unwrap();
    state.nonces.lock().unwrap().insert(req.ceremony_id, nonces);
    Json(SignRound1Reply {
        commitments: b64(&bytes),
    })
}

async fn malicious_round2(
    State(state): State<Arc<MaliciousSignerState>>,
    Json(req): Json<SignRound2Body>,
) -> Json<SignRound2Reply> {
    let signing_package = SigningPackage::deserialize(&unb64(&req.signing_package)).unwrap();
    let nonces = state
        .nonces
        .lock()
        .unwrap()
        .remove(&req.ceremony_id)
        .unwrap();
    let share =
        broauth_frost::round2_sign(&signing_package, &nonces, &state.bogus_key_package).unwrap();
    Json(SignRound2Reply {
        signature_share: b64(&share.serialize()),
    })
}

/// Same shape, but returns undecodable garbage instead of a well-formed
/// (if wrong-key) share - the "malformed", not "adversarial", half of the
/// instruction's "malformed or adversarial signature share".
async fn malformed_round2(
    State(_state): State<Arc<MaliciousSignerState>>,
    Json(_req): Json<SignRound2Body>,
) -> Json<SignRound2Reply> {
    Json(SignRound2Reply {
        signature_share: b64(b"not a real frost signature share"),
    })
}

async fn spawn_malicious_signer(
    bogus_key_package: KeyPackage,
    malformed: bool,
) -> (SignerPeer, tokio::task::JoinHandle<()>) {
    let state = Arc::new(MaliciousSignerState {
        bogus_key_package,
        nonces: Mutex::new(HashMap::new()),
    });
    let app = if malformed {
        Router::new()
            .route("/sign/round1", post(malicious_round1))
            .route("/sign/round2", post(malformed_round2))
            .with_state(state)
    } else {
        Router::new()
            .route("/sign/round1", post(malicious_round1))
            .route("/sign/round2", post(malicious_round2))
            .with_state(state)
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral malicious signer port");
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (
        SignerPeer {
            identifier: Identifier::try_from(2u16).unwrap(),
            base_url: format!("http://{addr}"),
            bearer_token: "irrelevant-malicious-signer-does-not-check-this".to_string(),
        },
        handle,
    )
}

/// Runs a real 2-of-2 DKG ceremony with two genuinely honest, real
/// `broauth-signer` HTTP servers, returning a real, legitimate
/// `IssuerConfig` plus the list of `(identifier, base_url)` for each real
/// signer - so the caller can later substitute one entry for a malicious
/// stand-in while keeping the same, legitimately-derived group public key.
async fn honest_two_of_two_issuer() -> (IssuerConfig, reqwest::Client, common::SignerGuard) {
    common::spawn_issuer_with(MAX_SIGNERS, MIN_SIGNERS).await
}

#[tokio::test]
#[ignore = "spawns real HTTP servers and binds real ports; run explicitly"]
async fn coordinator_rejects_an_adversarial_signature_share_from_a_compromised_signer() {
    let (mut issuer, http_client, _honest_signers) = honest_two_of_two_issuer().await;

    // A completely unrelated throwaway group - its identifier-2 KeyPackage
    // is real and well-formed, but belongs to the wrong group entirely.
    let bogus_group = broauth_frost::generate_with_dealer(2, 2, &mut rand::rngs::OsRng).unwrap();
    let bogus_key_package = bogus_group
        .key_packages
        .get(&Identifier::try_from(2u16).unwrap())
        .unwrap()
        .clone();

    let (malicious_peer, _malicious_handle) =
        spawn_malicious_signer(bogus_key_package, false).await;

    // Post-DKG compromise: the real group's public key is untouched, but
    // whoever the coordinator now reaches at identifier 2's address is not
    // the honest signer that participated in DKG.
    issuer.signers[1] = malicious_peer;

    let claims = [("role".to_string(), json!("byzantine-signer-test"))]
        .into_iter()
        .collect();
    let result = issue_credential(&issuer, &http_client, [7u8; 32], claims).await;

    assert!(
        result.is_err(),
        "a signature share from a signer that does not hold the real key must never be \
         accepted into a valid aggregate signature, well-formed or not: {result:?}"
    );
}

#[tokio::test]
#[ignore = "spawns real HTTP servers and binds real ports; run explicitly"]
async fn coordinator_rejects_a_malformed_signature_share_from_a_compromised_signer() {
    let (mut issuer, http_client, _honest_signers) = honest_two_of_two_issuer().await;

    let bogus_group = broauth_frost::generate_with_dealer(2, 2, &mut rand::rngs::OsRng).unwrap();
    let bogus_key_package = bogus_group
        .key_packages
        .get(&Identifier::try_from(2u16).unwrap())
        .unwrap()
        .clone();

    let (malicious_peer, _malicious_handle) = spawn_malicious_signer(bogus_key_package, true).await;
    issuer.signers[1] = malicious_peer;

    let claims = [("role".to_string(), json!("byzantine-signer-test"))]
        .into_iter()
        .collect();
    let result = issue_credential(&issuer, &http_client, [7u8; 32], claims).await;

    assert!(
        result.is_err(),
        "undecodable signature-share bytes must be rejected, not silently skipped or \
         substituted: {result:?}"
    );
}
