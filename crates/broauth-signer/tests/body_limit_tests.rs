//! A signer reads request bodies only from the coordinator, but it reads them
//! before authentication can reject anything, and axum's per-extractor default
//! is 2 MiB. Every legitimate signer request is small: a ceremony id in round 1,
//! one signing package in round 2, a few base64 packages per signer in DKG.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use broauth_frost::Identifier;
use broauth_signer::state::SignerState;
use tower::ServiceExt;
use uuid::Uuid;

#[tokio::test]
async fn an_oversized_request_body_is_refused_with_413() {
    let dir = std::env::temp_dir().join(format!("broauth-signer-limit-{}", Uuid::new_v4()));
    let state = Arc::new(SignerState::new(
        Identifier::try_from(1u16).unwrap(),
        3,
        2,
        "limit-test-bearer".to_string(),
        dir.clone(),
        None,
        None,
        age::x25519::Identity::generate(),
    ));
    let app = broauth_signer::routes::router(state);

    let body = serde_json::to_vec(&serde_json::json!({
        "ceremony_id": Uuid::new_v4(),
        "padding": "x".repeat(1024 * 1024),
    }))
    .unwrap();
    let request = Request::builder()
        .method("POST")
        .uri("/sign/round1")
        .header("authorization", "Bearer limit-test-bearer")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let status = app.oneshot(request).await.unwrap().status();
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}
