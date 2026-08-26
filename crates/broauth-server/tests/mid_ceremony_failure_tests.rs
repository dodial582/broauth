//! Release-gate re-verification, P2 Test C: the one named gap
//! `docs/DESIGN_DELTA.md` item 107 and `docs/AUDIT_NOTES.md` both already
//! state honestly but neither had an automated test for - "a signer that
//! answers round1 but goes down before round2 of that *same* ceremony is
//! not failed over mid-ceremony." `frost_sign_ceremony`
//! (`crates/broauth-server/src/credential.rs`) only retries/skips signers
//! at round1; its round2 loop iterates the fixed `participants` list round1
//! already committed to and propagates the first error with `?`, no
//! fallback onto any spare.
//!
//! This test proves that claim directly rather than trusting the comment:
//! a real 3-of-2 topology (matching the documented production default,
//! `docs/DESIGN_DELTA_DRAFT_B1.md`) where a genuine spare signer exists and
//! is never even asked, because round1 already found 2 honest participants
//! before reaching it - then one of *those two already-selected*
//! participants fails at round2. Expected, per the gap's own description:
//! the ceremony fails outright, cleanly, with no partial credential -
//! never a silent fallback onto the idle spare.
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
use broauth_server::credential::issue_credential;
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

#[tokio::test]
#[ignore = "spawns real HTTP servers and binds real ports; run explicitly"]
async fn ceremony_fails_cleanly_when_a_round1_participant_dies_before_round2() {
    let (mut issuer, http_client, _signers) = common::spawn_issuer_with(3, 2).await;

    // Signers are tried in list order at round1 and round1 stops as soon
    // as `min_signers` (2) have answered - so signers[0] and signers[1]
    // are the ones actually selected as participants; signers[2] is the
    // genuine, never-asked spare this test's doc comment describes.
    let real_base_url_of_signer_1 = issuer.signers[1].base_url.clone();
    let flaky_proxy_url = spawn_flaky_proxy(real_base_url_of_signer_1).await;
    issuer.signers[1] = SignerPeer {
        identifier: issuer.signers[1].identifier,
        base_url: flaky_proxy_url,
        bearer_token: "irrelevant-proxy-does-not-check-this".to_string(),
    };

    let claims = [("role".to_string(), json!("mid-ceremony-failure-test"))]
        .into_iter()
        .collect();
    let result = issue_credential(&issuer, &http_client, [9u8; 32], claims).await;

    assert!(
        result.is_err(),
        "a participant that answered round1 but fails round2 must fail the whole ceremony \
         cleanly - never a partial/corrupt signature, and never a silent fallback onto the \
         idle third signer that round1 never asked: {result:?}"
    );
    let message = format!("{}", result.unwrap_err());
    assert!(
        message.contains("round2"),
        "the error should name round2 specifically, so an operator can tell this apart from a \
         round1 unreachable-signer failure: {message}"
    );
}
