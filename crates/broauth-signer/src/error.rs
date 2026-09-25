use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SignerError {
    #[error("unauthorized")]
    Unauthorized,

    #[error("DKG has already completed - this endpoint is only valid before that")]
    DkgAlreadyComplete,

    #[error("DKG has not reached the required phase for this call yet")]
    DkgWrongPhase,

    #[error("this signer has no key package yet - DKG has not completed")]
    NoKeyPackage,

    #[error("no signing ceremony found for this ceremony_id, or it already completed")]
    UnknownCeremony,

    #[error("a signing ceremony with this ceremony_id is already awaiting round 2")]
    DuplicateCeremony,

    /// `state::MAX_PENDING_CEREMONIES` live ceremonies already await round 2.
    /// 503, so the coordinator treats this signer as unavailable for round 1
    /// and uses a spare.
    #[error("too many signing ceremonies are awaiting round 2; retry shortly")]
    Busy,

    #[error("invalid base64 or malformed FROST wire data: {0}")]
    Malformed(String),

    #[error("DKG round2 transport encryption/decryption failed: {0}")]
    Transport(String),

    #[error("FROST protocol error: {0}")]
    Frost(#[from] broauth_frost::FrostError),

    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    message: String,
}

impl SignerError {
    fn parts(&self) -> (StatusCode, &'static str) {
        match self {
            SignerError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            SignerError::DkgAlreadyComplete => (StatusCode::CONFLICT, "dkg_already_complete"),
            SignerError::DkgWrongPhase => (StatusCode::CONFLICT, "dkg_wrong_phase"),
            SignerError::NoKeyPackage => (StatusCode::SERVICE_UNAVAILABLE, "no_key_package"),
            SignerError::UnknownCeremony => (StatusCode::NOT_FOUND, "unknown_ceremony"),
            SignerError::DuplicateCeremony => (StatusCode::CONFLICT, "duplicate_ceremony"),
            SignerError::Busy => (StatusCode::SERVICE_UNAVAILABLE, "busy"),
            SignerError::Malformed(_) => (StatusCode::BAD_REQUEST, "malformed"),
            SignerError::Transport(_) => (StatusCode::BAD_REQUEST, "transport_crypto_error"),
            SignerError::Frost(_) => (StatusCode::BAD_REQUEST, "frost_protocol_error"),
            SignerError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        }
    }
}

impl IntoResponse for SignerError {
    fn into_response(self) -> Response {
        let (status, error) = self.parts();
        let message = self.to_string();
        (status, Json(ErrorBody { error, message })).into_response()
    }
}
