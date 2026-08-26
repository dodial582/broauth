//! Loads this process's at-rest encryption identity - the key that
//! protects its persisted `KeyPackage` on disk (`storage.rs`), separate
//! from `SignerState::dkg_transport_identity` (which protects only the
//! in-flight DKG round-2 relay, never touches disk, and is regenerated
//! every process start). See `docs/OPERATIONS.md` for the operator
//! responsibility this creates.
use std::env;

/// Reads `BROAUTH_AGE_IDENTITY` (the identity string directly) or
/// `BROAUTH_AGE_IDENTITY_FILE` (a path to a file containing it), in that
/// order. Fails loudly - refusing to start - if neither is set, rather
/// than falling back to any kind of default or generated key, which would
/// silently defeat the point of encrypting secrets at rest.
///
/// Deliberately does not use `age::IdentityFile` (which returns boxed,
/// possibly-plugin identities meant for multi-identity/SSH/plugin use):
/// this process only ever needs exactly one concrete `x25519::Identity`,
/// so a plain first-non-comment-line parse of the file is enough and
/// keeps the concrete type usable directly for both encrypt (`to_public`)
/// and decrypt.
pub fn load_identity() -> Result<age::x25519::Identity, String> {
    if let Ok(raw) = env::var("BROAUTH_AGE_IDENTITY") {
        return parse_identity(raw.trim(), "BROAUTH_AGE_IDENTITY");
    }
    if let Ok(path) = env::var("BROAUTH_AGE_IDENTITY_FILE") {
        let contents = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read BROAUTH_AGE_IDENTITY_FILE ({path}): {e}"))?;
        let identity_line = contents
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            .ok_or_else(|| format!("{path} contains no identity line"))?;
        return parse_identity(identity_line, &path);
    }
    Err(
        "one of BROAUTH_AGE_IDENTITY or BROAUTH_AGE_IDENTITY_FILE must be set - this key \
         encrypts this signer's persisted key package at rest and must never be committed \
         or stored in a database; see docs/OPERATIONS.md"
            .to_string(),
    )
}

fn parse_identity(raw: &str, source: &str) -> Result<age::x25519::Identity, String> {
    raw.parse::<age::x25519::Identity>()
        .map_err(|e| format!("{source} is not a valid age identity: {e}"))
}
