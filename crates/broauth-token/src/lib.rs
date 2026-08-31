//! A JWT/JWS verifier designed so the classic algorithm-confusion attack family
//! (alg:none, RS256->HS256 key confusion, kid injection, jku/x5u SSRF) is
//! structurally unrepresentable in the API, not just handled by a runtime
//! allowlist that a future change could weaken. See docs/THREAT_MODEL.md #5 and
//! docs/SECURITY_REVIEW_CHECKLIST.md in the broauth project root for the
//! full reasoning; `tests/attack_regressions.rs` proves each specific claim.

mod dpop;
mod error;
mod header;
mod key;
mod sign;
mod verifier;

pub use dpop::{
    VerifiedDpopProof, access_token_hash, create_dpop_proof, create_dpop_proof_with_ath,
    verify_dpop_proof,
};
pub use error::VerifyError;
pub use key::{BoundKey, HmacSecret};
pub use sign::{sign_ed25519, sign_hmac_sha256};
pub use verifier::{Verifier, VerifierRegistry};
