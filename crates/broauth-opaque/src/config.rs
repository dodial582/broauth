use opaque_ke::ServerSetup;
use rand_core::{CryptoRng, RngCore};

use crate::cipher_suite::BroAuthCipherSuite;
use crate::error::OpaqueError;

/// The server's OPAQUE master configuration - what test #5 in this crate's
/// design brief calls "a server config." Two independently-generated
/// `ServerConfig`s produce different underlying OPRF seeds/keys, so a
/// registration record created under one cannot complete login against the
/// other (see `tests/correctness.rs`).
pub struct ServerConfig(ServerSetup<BroAuthCipherSuite>);

impl ServerConfig {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self(ServerSetup::new(rng))
    }

    pub(crate) fn inner(&self) -> &ServerSetup<BroAuthCipherSuite> {
        &self.0
    }

    pub fn serialize(&self) -> Vec<u8> {
        self.0.serialize().to_vec()
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, OpaqueError> {
        Ok(Self(ServerSetup::deserialize(bytes)?))
    }
}
