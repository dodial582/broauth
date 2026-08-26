//! Loads this coordinator process's at-rest encryption identity - the key
//! that protects the persisted OPAQUE server config on disk
//! (`config.rs`). See `docs/OPERATIONS.md` for the operator
//! responsibility this creates. Identical shape to `broauth-signer`'s own
//! `age_identity` module, deliberately not shared between the two crates:
//! each process must be provisioned with its *own* identity - compromising
//! one process's on-disk ciphertext without also compromising that
//! specific process's key/env var must reveal nothing.
use std::env;

/// Reads `BROAUTH_AGE_IDENTITY` (the identity string directly) or
/// `BROAUTH_AGE_IDENTITY_FILE` (a path to a file containing it), in that
/// order. Fails loudly - refusing to start - if neither is set.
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
         encrypts this coordinator's persisted OPAQUE server config at rest and must never \
         be committed or stored in the database; see docs/OPERATIONS.md"
            .to_string(),
    )
}

fn parse_identity(raw: &str, source: &str) -> Result<age::x25519::Identity, String> {
    raw.parse::<age::x25519::Identity>()
        .map_err(|e| format!("{source} is not a valid age identity: {e}"))
}
