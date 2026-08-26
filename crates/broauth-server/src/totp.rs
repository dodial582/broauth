//! RFC 6238 TOTP as a second factor alongside OPAQUE, not a replacement
//! (docs/NEXT_PHASE_PLAN.md Phase 3) - delegates entirely to `totp-rs`,
//! consistent with this project's standing rule that no cryptographic
//! primitive is hand-rolled anywhere in this codebase
//! (docs/AUDIT_NOTES.md's cryptographic-architecture table).
use totp_rs::{Algorithm, Builder, Totp, TotpError};

/// 160 bits - RFC 4226 §4/RFC 6238's own recommended HOTP/TOTP secret
/// length, not an arbitrary choice.
pub const TOTP_SECRET_BYTES: usize = 20;

/// `Algorithm::SHA1`, not the stronger-sounding SHA256/SHA512options
/// `totp-rs` also offers - per that crate's own documented, primary-source
/// warning: "some authenticator apps will accept the SHA256 and SHA512
/// algorithms but silently fallback to SHA1 which will make the check()
/// function fail due to mismatched algorithms... Use the SHA1 algorithm
/// to avoid this problem." Real-world authenticator-app compatibility,
/// not a security downgrade - RFC 6238 itself defines SHA1 as the
/// baseline algorithm.
pub fn build_totp(secret: Vec<u8>, account_name: &str) -> Result<Totp, TotpError> {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_secret(secret)
        .with_account_name(account_name)
        .with_issuer(Some("broauth"))
        .build()
}
