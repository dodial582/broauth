use broauth_opaque::ExportKey;
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;

/// Domain-separation label for this specific derivation, so a future
/// derivation from the same export_key for a different purpose (were one ever
/// added) can never collide with this one even by accident.
const INFO_LABEL: &[u8] = b"broauth-device-key-v1";

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("HKDF-Expand failed to produce output of the requested length")]
    HkdfExpand,
}

/// The on-device Ed25519 keypair used for DPoP proofs and credential binding.
/// Constructed with `ed25519-dalek` pinned at the workspace level (see the
/// root Cargo.toml) to the exact version `broauth-token` uses, so the
/// `VerifyingKey` this produces is directly usable in
/// `broauth_token::BoundKey::Ed25519` with no conversion.
pub struct DeviceKeypair {
    signing_key: SigningKey,
}

impl DeviceKeypair {
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }
}

/// Derives a device-bound Ed25519 keypair from an OPAQUE `export_key` and a
/// per-device random seed.
///
/// # Design (HKDF-SHA256, RFC 5869)
/// - **Extract**: `PRK = HKDF-Extract(salt = None, IKM = export_key)`. The
///   export_key is the actual secret entropy source here (it's derived from
///   the user's password via OPAQUE); no salt is mixed in at this stage
///   because the diversification this function needs to provide is per-device,
///   not per-registration, and belongs in the Expand step's `info` instead.
/// - **Expand**: `OKM = HKDF-Expand(PRK, info = INFO_LABEL || device_seed, L = 32)`.
///   Two different `device_seed`s produce two different `info` values and
///   therefore two completely different 32-byte outputs, even from the
///   identical `export_key` - this is the fix for the design flaw recorded in
///   docs/DESIGN_DELTA.md (the original single-key derivation was
///   deterministic in the password alone, breaking multi-device support).
/// - The 32-byte OKM is used directly as an Ed25519 `SecretKey` seed
///   (`ed25519_dalek::SigningKey::from_bytes`), which is exactly the input
///   shape that type expects - no reinterpretation or truncation needed.
///
/// `device_seed` is generated once per device, stored locally by the caller,
/// and never transmitted - `broauth-cli`'s state file only ever persists
/// the resulting `verifying_key` (public), never `device_seed` or the
/// `SigningKey` this function returns.
pub fn derive_device_keypair(
    export_key: &ExportKey,
    device_seed: &[u8; 32],
) -> Result<DeviceKeypair, BridgeError> {
    let hk = Hkdf::<Sha256>::new(None, export_key.as_bytes());
    let mut info = Vec::with_capacity(INFO_LABEL.len() + device_seed.len());
    info.extend_from_slice(INFO_LABEL);
    info.extend_from_slice(device_seed);

    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .map_err(|_| BridgeError::HkdfExpand)?;

    Ok(DeviceKeypair {
        signing_key: SigningKey::from_bytes(&okm),
    })
}
