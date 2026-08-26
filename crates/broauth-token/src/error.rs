use thiserror::Error;

/// Every failure mode is deliberately generic where the specific reason would help
/// an attacker distinguish "almost right" from "completely wrong" (see
/// docs/PROTOCOL_SPEC.md's error protocol). `Malformed` and `AlgorithmMismatch` are
/// kept as separate variants because they're diagnostic during development and
/// don't individually leak anything exploitable about a specific key or signature.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("malformed token")]
    Malformed,

    #[error("disallowed header field present: {0}")]
    DisallowedHeaderField(&'static str),

    #[error("algorithm mismatch")]
    AlgorithmMismatch,

    #[error("signature verification failed")]
    SignatureInvalid,

    #[error("key id not found in registry")]
    KeyNotFound,
}
