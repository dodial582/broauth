//! A signer that answers round 1 of a FROST ceremony and then dies before
//! round 2 - against real signers, through a proxy that forwards round 1 to
//! a real key share and answers round 2 with 503.
//!
//! This file used to assert the ceremony FAILS, pinning the gap
//! `docs/DESIGN_DELTA.md` item 107 described: round 2 had no failover. Item
//! 154 closed that gap - a round-2 failure now restarts the ceremony, with
//! fresh nonces, without the failed signer. The old assertion then failed the
//! first time CI actually ran it (the previous account's Actions never started
//! a job), because the ceremony correctly succeeded on the spare.
//!
//! What still matters is kept in both directions:
//! - with a spare signer, the request succeeds and the credential verifies
//!   against the real DKG group key - never a partial or corrupt signature;
//! - with no spare, the ceremony fails cleanly, and the error names round 2 so
//!   an operator can tell it apart from a round-1 unreachable signer.
//!
//! `#[ignore]`d for the same reason `byzantine_signer_tests.rs` is: real
//! bound ports, real Tokio-hosted HTTP servers standing in for signer
//! processes. Run explicitly:
//! `cargo test --test mid_ceremony_failure_tests -- --ignored --nocapture`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use broauth_server::credential::{issue_credential, verify_credential};
use broauth_server::frost_config::SignerPeer;
use serde_json::{Value, json};

mod common;

/// Forwards `/sign/round1` to a real, honest signer's real address (a
/// genuine commitment from the real key share, so this stand-in is
/// selected as a round1 participant exactly like the real signer would
/// be) but answers `/sign/round2` with a bare 503 - standing in for "this
/// process crashed/became unreachable after round1 completed but before
/// round2 arrived," never forwarding round2 to the real signer at all.
struct FlakyProxyState {
    real_base_url: String,
    http_client: reqwest::Client,
}

async fn proxy_round1(
    State(state): State<Arc<FlakyProxyState>>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    let response = state
        .http_client
        .post(format!("{}/sign/round1", state.real_base_url))
        .bearer_auth(real_signer_bearer_token())
        .json(&body)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let json_body: Value = response.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(json_body))
}

async fn proxy_round2_always_fails(
    State(_state): State<Arc<FlakyProxyState>>,
    Json(_body): Json<Value>,
) -> StatusCode {
    // The signer "went down": no forwarding, no real round2 call at all.
    StatusCode::SERVICE_UNAVAILABLE
}

/// The bearer token `common::spawn_issuer_with` hardcodes for every real
/// signer it spawns - the proxy needs it to authenticate its forwarded
/// round1 call as if it were the coordinator itself.
fn real_signer_bearer_token() -> &'static str {
    "test-signer-bearer-token"
}

async fn spawn_flaky_proxy(real_base_url: String) -> String {
    let state = Arc::new(FlakyProxyState {
        real_base_url,
        http_client: reqwest::Client::new(),
    });
    let app = Router::new()
        .route("/sign/round1", post(proxy_round1))
        .route("/sign/round2", post(proxy_round2_always_fails))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral proxy port");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// Replaces `issuer.signers[index]` with a proxy that answers round 1 from the
/// real signer and fails round 2.
async fn make_signer_die_before_round2(
    issuer: &mut broauth_server::config::IssuerConfig,
    index: usize,
) {
    let flaky_proxy_url = spawn_flaky_proxy(issuer.signers[index].base_url.clone()).await;
    issuer.signers[index] = SignerPeer {
        identifier: issuer.signers[index].identifier,
        base_url: flaky_proxy_url,
        bearer_token: "irrelevant-proxy-does-not-check-this".to_string(),
    };
}

fn claims() -> std::collections::BTreeMap<String, Value> {
    [("role".to_string(), json!("mid-ceremony-failure-test"))]
        .into_iter()
        .collect()
}

#[tokio::test]
#[ignore = "spawns real HTTP servers and binds real ports; run explicitly"]
async fn a_spare_signer_completes_the_ceremony_when_a_round1_participant_dies_before_round2() {
    let (mut issuer, http_client, _signers) = common::spawn_issuer_with(3, 2).await;
    // Round 1 stops once `min_signers` (2) answer, so signers[0] and
    // signers[1] are the participants and signers[2] is the unasked spare.
    make_signer_die_before_round2(&mut issuer, 1).await;

    let credential = issue_credential(&issuer, &http_client, [9u8; 32], claims())
        .await
        .expect("with a spare available, a round-2 failure must not fail the request");
    verify_credential(&issuer, &credential).expect(
        "the restarted ceremony must produce a signature valid under the real DKG group key - \
         never a partial or corrupt one",
    );
}

#[tokio::test]
#[ignore = "spawns real HTTP servers and binds real ports; run explicitly"]
async fn with_no_spare_a_round2_failure_fails_the_ceremony_cleanly() {
    // 2-of-2: no spare exists, so the restart has nothing to use.
    let (mut issuer, http_client, _signers) = common::spawn_issuer_with(2, 2).await;
    make_signer_die_before_round2(&mut issuer, 1).await;

    let result = issue_credential(&issuer, &http_client, [9u8; 32], claims()).await;
    assert!(
        result.is_err(),
        "with no spare signer, a participant that fails round 2 must fail the ceremony: {result:?}"
    );
    let message = format!("{}", result.unwrap_err());
    assert!(
        message.contains("round2"),
        "the error should name round2, so an operator can tell this apart from a round-1 \
         unreachable-signer failure: {message}"
    );
}
