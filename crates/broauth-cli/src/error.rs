use thiserror::Error;

use crate::bridge::BridgeError;
use crate::registration::RegistrationError;

/// One top-level error type every `?` in CLI code propagates through. Each
/// variant's `#[error(...)]` message names the layer that failed in plain
/// English - so a user (or the demo's own error output) never just sees an
/// opaque "operation failed," and nothing about *which* underlying library
/// raised the problem is lost by unifying them into one type.
///
/// Two variants (`Registration`, `Json`) exist beyond the four-plus-Io set
/// this was originally sketched with - see docs/DESIGN_DELTA.md for why:
/// `RegistrationError` (Problem 2's own error type) needs a home that isn't
/// any of `Token`/`Opaque`/`Frost`/`Bridge` without losing information about
/// where it actually came from, and the CLI's state-file read/write can fail
/// with a malformed-JSON error distinct from a plain I/O error - conflating
/// the two into `Io` would misreport a corrupt state file as a disk problem.
#[derive(Debug, Error)]
pub enum BroAuthError {
    #[error("token layer failed: {0}")]
    Token(#[from] broauth_token::VerifyError),

    #[error("OPAQUE layer failed: {0}")]
    Opaque(#[from] broauth_opaque::OpaqueError),

    #[error("FROST layer failed: {0}")]
    Frost(#[from] broauth_frost::FrostError),

    #[error("device-key bridge failed: {0}")]
    Bridge(#[from] BridgeError),

    #[error("registration failed: {0}")]
    Registration(#[from] RegistrationError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("state file is malformed: {0}")]
    Json(#[from] serde_json::Error),
}
