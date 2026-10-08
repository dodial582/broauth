use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_frost::PublicKeyPackage;
use broauth_opaque::ServerConfig as OpaqueServerConfig;

use crate::error::ServerError;
use crate::frost_config::{IssuerFrostFile, SignerPeer, SignersFile};

/// This server is now a pure FROST *coordinator* - it never holds a key
/// share (`docs/AUDIT_NOTES.md`'s architectural gap: previously this same
/// struct held every `KeyPackage` and ran the whole ceremony in one
/// process, meaning a compromise of this process alone could forge
/// credentials). `frost_public_key_package` is public data, loaded from a
/// file `dkg-setup` writes once the real, separate-process DKG ceremony
/// has completed - this struct cannot construct one on its own, on
/// purpose.
pub struct IssuerConfig {
    pub opaque_server_config: OpaqueServerConfig,
    pub frost_public_key_package: PublicKeyPackage,
    pub issuer_key_version: i32,
    pub min_signers: u16,
    pub signers: Vec<SignerPeer>,
    /// Release blocker B4 (`docs/DESIGN_DELTA.md`): `id_token::build_id_token`'s
    /// signing mode. `None` (the `BROAUTH_SIGNING_ALG=EdDSA` default, and
    /// this field's value on every deployment that never sets the env var
    /// at all) means zero change from this project's original behavior -
    /// FROST-signed EdDSA, exactly as `docs/AUDIT_SUMMARY.md` describes.
    /// `Some(key)` (`BROAUTH_SIGNING_ALG=RS256`) is additive, not a
    /// replacement - see `rsa_signing`'s own module doc comment for
    /// exactly what this does and does not change.
    pub rsa_signing_key: Option<aws_lc_rs::signature::RsaKeyPair>,
}

fn opaque_path(secrets_dir: &Path) -> PathBuf {
    secrets_dir.join("opaque-server-config.age")
}

fn decode_opaque_config(
    ciphertext: &[u8],
    identity: &age::x25519::Identity,
) -> Result<OpaqueServerConfig, ServerError> {
    let plaintext = age::decrypt(identity, ciphertext)
        .map_err(|e| ServerError::Internal(format!("cannot decrypt opaque config: {e}")))?;
    Ok(OpaqueServerConfig::deserialize(&plaintext)?)
}

fn load_or_generate_opaque_config(
    secrets_dir: &Path,
    identity: &age::x25519::Identity,
) -> Result<OpaqueServerConfig, ServerError> {
    let path = opaque_path(secrets_dir);
    match broauth_durable_file::read_published(&path) {
        Ok(ciphertext) => decode_opaque_config(&ciphertext, identity),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let candidate = OpaqueServerConfig::generate(&mut rand::rngs::OsRng);
            let ciphertext = age::encrypt(&identity.to_public(), &candidate.serialize())
                .map_err(|e| ServerError::Internal(format!("cannot encrypt opaque config: {e}")))?;
            broauth_durable_file::write_once_durably(&path, &ciphertext, 0o600)
                .map_err(|e| ServerError::Internal(format!("cannot publish opaque config: {e}")))?;
            let published = broauth_durable_file::read_published(&path).map_err(|e| {
                ServerError::Internal(format!("cannot read published opaque config: {e}"))
            })?;
            decode_opaque_config(&published, identity)
        }
        Err(e) => Err(ServerError::Internal(format!(
            "cannot read opaque config: {e}"
        ))),
    }
}

fn signers_path(secrets_dir: &Path) -> PathBuf {
    secrets_dir.join("signers.json")
}

fn issuer_frost_path(secrets_dir: &Path) -> PathBuf {
    secrets_dir.join("issuer-frost.json")
}

/// Loads the OPAQUE server config (generating and persisting it on first
/// run, exactly as before - this part of `secrets/` is unrelated to
/// FROST and still lives here) plus the real, operator-provisioned FROST
/// signer/public-key configuration. **Deliberately has no generation
/// fallback for the FROST half**: if `signers.json` or
/// `issuer-frost.json` is missing, this returns a real, actionable error
/// rather than silently falling back to any kind of local keygen - a
/// fallback here would silently reintroduce the exact single-process
/// forgery risk this refactor exists to close. Run the `dkg-setup`
/// binary against real, already-running `broauth-signer` processes first.
///
/// The OPAQUE config is encrypted at rest (GAP2, `docs/AUDIT_NOTES.md`):
/// `opaque-server-config.age` is age ciphertext, encrypted to
/// `at_rest_identity`'s own public key on first generation and decrypted
/// with the same identity on every reload - see `age_identity::load_identity`
/// and `docs/OPERATIONS.md` for where that identity comes from. FROST
/// material needs no equivalent treatment *here*: this coordinator never
/// holds a `KeyPackage` at all (that's `broauth-signer`'s own
/// `storage.rs`), and `issuer-frost.json`/`signers.json` carry only
/// public key material and network-transport bearer tokens, not
/// cryptographic secret shares.
pub fn load(
    secrets_dir: &Path,
    at_rest_identity: &age::x25519::Identity,
) -> Result<IssuerConfig, ServerError> {
    fs::create_dir_all(secrets_dir)
        .map_err(|e| ServerError::Internal(format!("cannot create secrets dir: {e}")))?;

    let opaque_server_config = load_or_generate_opaque_config(secrets_dir, at_rest_identity)?;

    let signers_bytes = fs::read(signers_path(secrets_dir)).map_err(|e| {
        ServerError::Internal(format!(
            "cannot read {}: {e} - this file lists the real, separate broauth-signer \
             processes this coordinator talks to; it must be provisioned by the operator, \
             not generated",
            signers_path(secrets_dir).display()
        ))
    })?;
    let signers_file: SignersFile = serde_json::from_slice(&signers_bytes)?;

    let issuer_bytes = fs::read(issuer_frost_path(secrets_dir)).map_err(|e| {
        ServerError::Internal(format!(
            "cannot read {}: {e} - run the `dkg-setup` binary against the real signer \
             processes listed in signers.json first; this coordinator does not generate FROST \
             keys itself",
            issuer_frost_path(secrets_dir).display()
        ))
    })?;
    let issuer_file: IssuerFrostFile = serde_json::from_slice(&issuer_bytes)?;
    let public_key_bytes = URL_SAFE_NO_PAD
        .decode(&issuer_file.public_key_package)
        .map_err(|e| ServerError::Internal(format!("invalid public_key_package encoding: {e}")))?;
    let frost_public_key_package = PublicKeyPackage::deserialize(&public_key_bytes)
        .map_err(broauth_frost::FrostError::from)?;

    // Release blocker B4: additive, opt-in RS256 id_token signing
    // (docs/DESIGN_DELTA.md, `rsa_signing`'s own module doc comment for
    // exactly what this does and does not change). Read directly here,
    // the same way `age_identity::load_identity` reads its own
    // `BROAUTH_AGE_IDENTITY`/`_FILE` env vars rather than main.rs passing
    // them in - this is the one function that owns everything about the
    // issuer's signing key material. Unset or exactly `"EdDSA"` is the
    // default, zero-change path; any other value is a real configuration
    // mistake and fails loudly rather than silently falling back, the
    // same "no silent fallback for a security-relevant setting" rule
    // every other required env var in this file already follows.
    let rsa_signing_key = match std::env::var("BROAUTH_SIGNING_ALG").as_deref() {
        Ok("RS256") => Some(crate::rsa_signing::load_or_generate(
            secrets_dir,
            at_rest_identity,
        )?),
        Ok("EdDSA") | Err(_) => None,
        Ok(other) => {
            return Err(ServerError::Internal(format!(
                "BROAUTH_SIGNING_ALG={other} is not a recognized signing mode - must be \
                 \"EdDSA\" (the default) or \"RS256\""
            )));
        }
    };

    Ok(IssuerConfig {
        opaque_server_config,
        frost_public_key_package,
        issuer_key_version: issuer_file.issuer_key_version,
        min_signers: signers_file.min_signers,
        signers: signers_file.signers,
        rsa_signing_key,
    })
}

/// `ISSUER_URL`, validated. Required: it is this deployment's identity - every
/// id_token's `iss`, the discovery document, the base every DPoP `htu` is
/// checked against, and the `aud` of every first-party access token - so a
/// missing value must stop startup, never fall back to a localhost default a
/// real deployment would then advertise to every client
/// (`tests/issuer_url_config_tests.rs`).
///
/// Must be an absolute `http`/`https` URL with a host and no query or fragment
/// (OpenID Connect Discovery 1.0 §3). Returned exactly as configured, because
/// relying parties compare `iss` as a string.
pub fn resolve_issuer_url(value: Option<&str>) -> Result<String, String> {
    let raw = value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            "ISSUER_URL must be set to this deployment's public issuer URL, e.g. \
         https://id.example.com (docs/DEPLOYMENT.md)"
                .to_string()
        })?;
    let parsed =
        url::Url::parse(raw).map_err(|e| format!("ISSUER_URL {raw:?} is not a URL: {e}"))?;
    if !matches!(parsed.scheme(), "https" | "http") || !parsed.has_host() {
        return Err(format!(
            "ISSUER_URL {raw:?} must be an absolute http or https URL with a host"
        ));
    }
    if raw.contains('?') || raw.contains('#') {
        return Err(format!(
            "ISSUER_URL {raw:?} must not contain a query or fragment"
        ));
    }
    Ok(raw.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::{Arc, Barrier};

    use super::*;

    #[test]
    fn concurrent_coordinators_load_one_opaque_server_config() {
        let dir =
            std::env::temp_dir().join(format!("broauth-opaque-race-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let identity = Arc::new(age::x25519::Identity::generate());
        let start = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let dir = dir.clone();
                let identity = Arc::clone(&identity);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    load_or_generate_opaque_config(&dir, &identity).map(|config| config.serialize())
                })
            })
            .collect();
        let configs: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap().unwrap())
            .collect();
        let persisted = load_or_generate_opaque_config(&dir, &identity)
            .unwrap()
            .serialize();
        assert!(
            configs.iter().all(|config| config == &persisted),
            "all coordinators must use the one persisted OPAQUE config"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn opaque_config_read_error_does_not_generate_replacement() {
        let dir =
            std::env::temp_dir().join(format!("broauth-opaque-error-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(opaque_path(&dir)).unwrap();
        let identity = age::x25519::Identity::generate();
        let result = load_or_generate_opaque_config(&dir, &identity);
        assert!(
            matches!(result, Err(ServerError::Internal(message)) if message.starts_with("cannot read opaque config:"))
        );
        fs::remove_dir_all(&dir).ok();
    }
}
