use std::collections::HashMap;

use base64::Engine;

use crate::error::VerifyError;
use crate::header::parse_header_strict;
use crate::key::BoundKey;

/// Verifies tokens against exactly one key, bound at construction time. Note
/// what `verify` does *not* take as a parameter: there is no `algorithm`
/// argument here that a caller could accidentally populate from attacker/config
/// input. The algorithm is implicit in `self.key` and always was.
pub struct Verifier {
    key: BoundKey,
}

impl Verifier {
    pub fn new(key: BoundKey) -> Self {
        Self { key }
    }

    /// Verifies a compact JWS and returns its decoded payload on success.
    pub fn verify(&self, token: &str) -> Result<serde_json::Value, VerifyError> {
        let mut segments = token.split('.');
        let header_b64 = segments.next().ok_or(VerifyError::Malformed)?;
        let payload_b64 = segments.next().ok_or(VerifyError::Malformed)?;
        let signature_b64 = segments.next().ok_or(VerifyError::Malformed)?;
        if segments.next().is_some() {
            return Err(VerifyError::Malformed); // more than 3 segments: reject, don't ignore the tail
        }

        let header = parse_header_strict(header_b64)?;

        // Exact, case-sensitive comparison against the algorithm bound to this
        // key. No normalization, no fallback, no "if unrecognized, try default."
        if header.alg != self.key.canonical_alg_name() {
            return Err(VerifyError::AlgorithmMismatch);
        }

        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(signature_b64)
            .map_err(|_| VerifyError::Malformed)?;

        self.key
            .verify_signature(signing_input.as_bytes(), &signature)?;

        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| VerifyError::Malformed)?;
        serde_json::from_slice(&payload_bytes).map_err(|_| VerifyError::Malformed)
    }
}

/// Multi-key verification via `kid`. The map is closed and populated once by the
/// integrator at startup - `kid` is only ever used as an equality-comparable
/// `HashMap` key here. There is no code path from a `kid` string to a filesystem
/// path, database query, or URL: an unregistered `kid` is a hard `KeyNotFound`,
/// never a fallback to "try every key" or "treat as a lookup key elsewhere."
pub struct VerifierRegistry(HashMap<String, Verifier>);

impl VerifierRegistry {
    pub fn new() -> Self {
        Self(HashMap::new())
    }

    pub fn register(&mut self, kid: impl Into<String>, verifier: Verifier) {
        self.0.insert(kid.into(), verifier);
    }

    pub fn verify(&self, token: &str) -> Result<serde_json::Value, VerifyError> {
        let header_b64 = token.split('.').next().ok_or(VerifyError::Malformed)?;
        let header = parse_header_strict(header_b64)?;
        let kid = header.kid.ok_or(VerifyError::KeyNotFound)?;
        let verifier = self.0.get(&kid).ok_or(VerifyError::KeyNotFound)?;
        verifier.verify(token)
    }
}

impl Default for VerifierRegistry {
    fn default() -> Self {
        Self::new()
    }
}
