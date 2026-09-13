mod dkg;
mod sign;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};

use crate::state::SignerState;

/// Ceiling on any request body a signer reads - checked before authentication
/// can refuse the request. axum's per-extractor default was 2 MiB. The largest
/// legitimate body, a DKG round-3 request, is a few base64 packages per signer:
/// kilobytes (`tests/body_limit_tests.rs`, and `protocol_tests.rs` runs a
/// complete 3-of-5 DKG under this limit).
pub const MAX_REQUEST_BODY_BYTES: usize = 256 * 1024;

pub fn router(state: Arc<SignerState>) -> Router {
    Router::new()
        .route("/dkg/transport-key", get(dkg::transport_key))
        .route("/dkg/round1", post(dkg::round1))
        .route("/dkg/round2", post(dkg::round2))
        .route("/dkg/round3", post(dkg::round3))
        .route("/sign/round1", post(sign::round1))
        .route("/sign/round2", post(sign::round2))
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
}
