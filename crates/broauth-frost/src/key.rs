use base64::Engine;

use crate::error::FrostError;

/// The FROST group's public verifying key - identical for every participant
/// (see docs/DESIGN_DELTA.md item 9), not a per-signer key. This is the value
/// a third-party Credential Verifier needs to check `issuer_signature` on any
/// credential (docs/SYSTEM_ARCHITECTURE.md's Credential Verifier component),
/// and the JWK-discovery gap identified in docs/DESIGN_SUMMARY.md.
pub struct GroupPublicKey(frost_ed25519::VerifyingKey);

impl GroupPublicKey {
    pub(crate) fn new(key: frost_ed25519::VerifyingKey) -> Self {
        Self(key)
    }

    /// Rebuilds the wrapper from a `PublicKeyPackage` loaded from disk
    /// (`broauth-server`'s `IssuerConfig`, reloaded across restarts) -
    /// `KeyGenOutput` (`flow.rs`) was previously the only producer of a
    /// `GroupPublicKey`, which only existed at first-keygen time. A real
    /// server reloads its issuer keys without re-running keygen, and still
    /// needs to publish this same JWK at a JWKS endpoint.
    pub fn from_public_key_package(package: &frost_ed25519::keys::PublicKeyPackage) -> Self {
        Self(*package.verifying_key())
    }

    /// Serializes to a JWK JSON string per RFC 8037 (OKP/Ed25519), verified
    /// against the live RFC text, not recalled from memory (docs/DESIGN_DELTA.md
    /// item 10): `{"kty":"OKP","crv":"Ed25519","x":"<base64url, no padding>"}`.
    pub fn to_jwk_json(&self) -> Result<String, FrostError> {
        let raw = self.0.serialize().map_err(|_| FrostError::Serialization)?;
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let jwk = serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
        });
        serde_json::to_string(&jwk).map_err(|_| FrostError::Serialization)
    }

    pub fn verify(
        &self,
        message: &[u8],
        signature: &frost_ed25519::Signature,
    ) -> Result<(), FrostError> {
        self.0.verify(message, signature).map_err(FrostError::from)
    }
}
