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

/// Internal adversarial audit, Track 4: `load_identity`'s happy path is
/// exercised indirectly by `tests/e2e_real_processes.rs` (real subprocesses
/// booted with a real `BROAUTH_AGE_IDENTITY`), but none of its failure
/// branches - malformed identity string, wrong key type - had any coverage
/// anywhere. Unit-tests `parse_identity` directly (a pure function, no env
/// vars) rather than `load_identity` itself, deliberately: two tests in the
/// same binary both mutating the real process-global `BROAUTH_AGE_IDENTITY`
/// env var would race under cargo's default parallel-test execution -
/// `parse_identity` covers the actual security-relevant validation logic
/// without that risk.
#[cfg(test)]
mod tests {
    use age::secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn parse_identity_accepts_a_real_generated_identity() {
        let identity = age::x25519::Identity::generate();
        let raw = identity.to_string();
        let parsed = parse_identity(raw.expose_secret(), "TEST_SOURCE");
        // age::x25519::Identity deliberately does not implement Debug (it's
        // secret key material) - is_ok() is the whole assertion available.
        assert!(
            parsed.is_ok(),
            "a real, freshly-generated identity must parse"
        );
    }

    #[test]
    fn parse_identity_rejects_garbage() {
        let result = parse_identity("not-an-age-identity-at-all", "TEST_SOURCE");
        let message = match result {
            Err(message) => message,
            Ok(_) => panic!("garbage must not parse as a valid identity"),
        };
        assert!(
            message.contains("TEST_SOURCE"),
            "error must name which source failed to parse, not just that parsing failed: {message}"
        );
    }

    #[test]
    fn parse_identity_rejects_an_empty_string() {
        assert!(parse_identity("", "TEST_SOURCE").is_err());
    }

    #[test]
    fn parse_identity_rejects_a_public_key_where_an_identity_is_expected() {
        // A real, well-formed age *public* key (age1...) is a structurally
        // different, real age string - not garbage - but the wrong half of
        // the keypair. Confirms the identity parser doesn't loosely accept
        // "looks like an age string" the way a regex-based check might.
        let identity = age::x25519::Identity::generate();
        let public = identity.to_public().to_string();
        let result = parse_identity(&public, "TEST_SOURCE");
        assert!(
            result.is_err(),
            "a public key must never parse successfully as an identity (private key)"
        );
    }
}
