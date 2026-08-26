use ed25519_dalek::{Signature, Verifier as DalekVerifier, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::error::VerifyError;

type HmacSha256 = Hmac<Sha256>;

/// Wraps an HMAC secret as its own distinct type — there is no `From<VerifyingKey>
/// for HmacSecret` or other implicit conversion, so a public key can't *accidentally*
/// end up used as an HMAC secret through an automatic `.into()`. That said, this is
/// a secondary guard, not the primary defense against RS256->HS256-style confusion:
/// nothing stops a caller from manually copying a public key's raw bytes into
/// `HmacSecret::new(...)` if they deliberately chose to. The actual structural
/// defense lives in `Verifier` (see verifier.rs): each `Verifier` is bound to
/// exactly one `BoundKey` variant, so a token whose header claims a different
/// algorithm than the one that `Verifier` was constructed with is rejected before
/// its signature is ever inspected — regardless of what bytes were used to compute
/// that signature. See `tests/attack_regressions.rs` for the concrete proof.
#[derive(Clone)]
pub struct HmacSecret(Vec<u8>);

impl HmacSecret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The complete, closed set of algorithm/key combinations this crate will ever
/// verify. There is no "None"/unsecured variant — `alg: none` cannot be
/// represented here, let alone accepted. Each `Verifier` (see verifier.rs) is
/// bound to exactly one `BoundKey` at construction time; the token being
/// verified never gets a vote on which algorithm or key is used to check it.
pub enum BoundKey {
    Ed25519 { public: VerifyingKey },
    HmacSha256 { secret: HmacSecret },
}

impl BoundKey {
    /// The exact, case-sensitive header `alg` value this key will accept.
    /// There is no normalization step anywhere that would let a case variant
    /// (`hs256`, `Hs256`, ...) or `none`/`nOnE`/etc. slip through — the header's
    /// `alg` string is compared byte-for-byte against exactly this.
    pub(crate) fn canonical_alg_name(&self) -> &'static str {
        match self {
            BoundKey::Ed25519 { .. } => "EdDSA",
            BoundKey::HmacSha256 { .. } => "HS256",
        }
    }

    pub(crate) fn verify_signature(
        &self,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), VerifyError> {
        match self {
            BoundKey::Ed25519 { public } => {
                let sig_bytes: &[u8; 64] = signature
                    .try_into()
                    .map_err(|_| VerifyError::SignatureInvalid)?;
                let sig = Signature::from_bytes(sig_bytes);
                public
                    .verify(signing_input, &sig)
                    .map_err(|_| VerifyError::SignatureInvalid)
            }
            BoundKey::HmacSha256 { secret } => {
                let mut mac = HmacSha256::new_from_slice(&secret.0)
                    .map_err(|_| VerifyError::SignatureInvalid)?;
                mac.update(signing_input);
                // `verify_slice` is the hmac crate's own constant-time comparison —
                // deliberately not reimplemented here with a manual `==`/ct_eq call.
                mac.verify_slice(signature)
                    .map_err(|_| VerifyError::SignatureInvalid)
            }
        }
    }
}
