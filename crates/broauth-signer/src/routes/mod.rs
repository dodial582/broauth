mod dkg;
mod sign;

use std::sync::Arc;

use axum::Router;
use axum::routing::{get, post};

use crate::state::SignerState;

pub fn router(state: Arc<SignerState>) -> Router {
    Router::new()
        .route("/dkg/transport-key", get(dkg::transport_key))
        .route("/dkg/round1", post(dkg::round1))
        .route("/dkg/round2", post(dkg::round2))
        .route("/dkg/round3", post(dkg::round3))
        .route("/sign/round1", post(sign::round1))
        .route("/sign/round2", post(sign::round2))
        .with_state(state)
}
