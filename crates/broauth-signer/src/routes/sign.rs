use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use broauth_frost::{round1_commit, round2_sign};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::BearerAuth;
use crate::error::SignerError;
use crate::state::SignerState;
use crate::util::{b64_decode, b64_encode};

#[derive(Deserialize)]
pub struct SignRound1Request {
    ceremony_id: Uuid,
}

#[derive(Serialize)]
pub struct SignRound1Response {
    commitments: String,
}

/// `POST /sign/round1`. Requires a completed key package - see
/// `SignerState::key_package`, the single choke point every signing
/// handler goes through. Generates fresh, single-use nonces for this one
/// `ceremony_id` (a coordinator-assigned identifier for one credential or
/// ID-token signature, not reused across ceremonies) and returns only the
/// public commitments; the paired nonces stay in this process's memory
/// until `/sign/round2` consumes them.
pub async fn round1(
    _auth: BearerAuth,
    State(state): State<Arc<SignerState>>,
    Json(req): Json<SignRound1Request>,
) -> Result<Json<SignRound1Response>, SignerError> {
    let key_package = state.key_package()?;
    let (nonces, commitments) = round1_commit(&key_package, &mut rand::rngs::OsRng);

    let commitments_bytes = commitments
        .serialize()
        .map_err(|e| SignerError::Frost(broauth_frost::FrostError::from(e)))?;

    state.insert_signing_nonces(req.ceremony_id, nonces)?;

    Ok(Json(SignRound1Response {
        commitments: b64_encode(&commitments_bytes),
    }))
}

#[derive(Deserialize)]
pub struct SignRound2Request {
    ceremony_id: Uuid,
    /// The full `SigningPackage` the coordinator built from every
    /// participating signer's round-1 commitments.
    signing_package: String,
}

#[derive(Serialize)]
pub struct SignRound2Response {
    signature_share: String,
}

/// `POST /sign/round2`. Consumes (removes) this ceremony's stored nonces -
/// a second call with the same `ceremony_id` gets `UnknownCeremony`, not a
/// second signature share, matching `broauth_frost::SigningNonces`'s own
/// mandatory single-use enforcement one layer further out.
pub async fn round2(
    _auth: BearerAuth,
    State(state): State<Arc<SignerState>>,
    Json(req): Json<SignRound2Request>,
) -> Result<Json<SignRound2Response>, SignerError> {
    let key_package = state.key_package()?;
    let nonces = state
        .take_signing_nonces(req.ceremony_id)
        .ok_or(SignerError::UnknownCeremony)?;

    let signing_package_bytes = b64_decode(&req.signing_package)?;
    let signing_package = broauth_frost::SigningPackage::deserialize(&signing_package_bytes)
        .map_err(|e| SignerError::Frost(broauth_frost::FrostError::from(e)))?;

    let share = round2_sign(&signing_package, &nonces, &key_package)?;
    let share_bytes = share.serialize();

    Ok(Json(SignRound2Response {
        signature_share: b64_encode(&share_bytes),
    }))
}
