use thiserror::Error;

#[derive(Debug, Error)]
pub enum FrostError {
    #[error("FROST protocol error: {0}")]
    Protocol(#[from] frost_ed25519::Error),

    #[error("these signing nonces have already been used for a signing operation")]
    NonceAlreadyUsed,

    #[error("failed to serialize key material")]
    Serialization,
}
