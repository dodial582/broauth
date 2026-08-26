use thiserror::Error;

/// Deliberately collapses every OPAQUE-level failure (wrong password, malformed
/// message, reflected-value attack, internal library error) into one generic
/// variant for anything that happens *before* an identity is established - per
/// docs/PROTOCOL_SPEC.md's error protocol, a caller one level up (the eventual
/// `/v1/auth/login/*` handlers in broauth-server) must not let login failure
/// reasons leak. `Malformed` is kept distinct because it's about wire-format
/// input this crate receives, not about a password/identity being wrong.
#[derive(Debug, Error)]
pub enum OpaqueError {
    #[error("authentication or registration failed")]
    Failed,

    #[error("malformed OPAQUE message or record bytes")]
    Malformed,
}

impl<T> From<opaque_ke::errors::ProtocolError<T>> for OpaqueError {
    fn from(err: opaque_ke::errors::ProtocolError<T>) -> Self {
        match err {
            opaque_ke::errors::ProtocolError::SerializationError => OpaqueError::Malformed,
            _ => OpaqueError::Failed,
        }
    }
}
