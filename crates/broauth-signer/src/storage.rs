use std::fs;
use std::path::Path;

use broauth_frost::{KeyPackage, PublicKeyPackage};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct KeyPackageOnDisk {
    key_package: Vec<u8>,
    public_key_package: Vec<u8>,
}

fn path(secrets_dir: &Path) -> std::path::PathBuf {
    secrets_dir.join("key-package.age")
}

/// Encrypts to the process's own at-rest identity's public key before
/// writing - the standard "protect this local file" pattern (encrypt to
/// yourself, decrypt with the same key later), closing GAP2: this file
/// used to be plaintext JSON, protected only by OS file permissions.
pub fn save_key_package(
    secrets_dir: &Path,
    key_package: &KeyPackage,
    public_key_package: &PublicKeyPackage,
    at_rest_identity: &age::x25519::Identity,
) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(secrets_dir)?;
    let on_disk = KeyPackageOnDisk {
        key_package: key_package.serialize()?,
        public_key_package: public_key_package.serialize()?,
    };
    let plaintext = serde_json::to_vec(&on_disk)?;
    let ciphertext = age::encrypt(&at_rest_identity.to_public(), &plaintext)?;
    // Crash-durable and owner-only. This file is the signer's only copy of its
    // FROST key share: `fs::write` truncated it and wrote in place, so a crash
    // or full disk mid-write left a torn ciphertext that `load_key_package`
    // can no longer decrypt - the share is gone, and the quorum loses a member
    // until a new DKG. Written to a temp file, fsynced, renamed over, and the
    // directory fsynced; created 0600 (it was 0644), age-encrypted as before.
    broauth_durable_file::write_durably(&path(secrets_dir), &ciphertext, 0o600)?;
    Ok(())
}

pub fn load_key_package(
    secrets_dir: &Path,
    at_rest_identity: &age::x25519::Identity,
) -> Result<Option<(KeyPackage, PublicKeyPackage)>, Box<dyn std::error::Error>> {
    let ciphertext = match fs::read(path(secrets_dir)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let plaintext = age::decrypt(at_rest_identity, &ciphertext)?;
    let on_disk: KeyPackageOnDisk = serde_json::from_slice(&plaintext)?;
    let key_package = KeyPackage::deserialize(&on_disk.key_package)?;
    let public_key_package = PublicKeyPackage::deserialize(&on_disk.public_key_package)?;
    Ok(Some((key_package, public_key_package)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn scratch_dir() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("broauth-signer-storage-{}", uuid::Uuid::new_v4()))
    }

    fn only_entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A real dealer-generated FROST share survives save and load byte for
    /// byte, lands owner-only, and leaves no temporary file behind - and a
    /// second save (a deliberate re-run of DKG) replaces it whole.
    #[test]
    fn key_share_round_trips_owner_only_and_durably_replaced() {
        let dir = scratch_dir();
        let identity = age::x25519::Identity::generate();
        let mut rng = rand::rngs::OsRng;

        let first = broauth_frost::generate_with_dealer(3, 2, &mut rng).unwrap();
        let (id, key_package) = first.key_packages.iter().next().unwrap();
        save_key_package(&dir, key_package, &first.public_key_package, &identity).unwrap();

        let file = path(&dir);
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600,
            "the key share must be owner-only"
        );
        assert_eq!(only_entries(&dir), vec!["key-package.age".to_string()]);

        let (loaded, loaded_public) = load_key_package(&dir, &identity).unwrap().unwrap();
        assert_eq!(
            loaded.serialize().unwrap(),
            key_package.serialize().unwrap()
        );
        assert_eq!(
            loaded_public.serialize().unwrap(),
            first.public_key_package.serialize().unwrap()
        );

        let second = broauth_frost::generate_with_dealer(3, 2, &mut rng).unwrap();
        let replacement = &second.key_packages[id];
        save_key_package(&dir, replacement, &second.public_key_package, &identity).unwrap();
        let (reloaded, _) = load_key_package(&dir, &identity).unwrap().unwrap();
        assert_eq!(
            reloaded.serialize().unwrap(),
            replacement.serialize().unwrap()
        );
        assert_eq!(only_entries(&dir), vec!["key-package.age".to_string()]);

        fs::remove_dir_all(dir).unwrap();
    }
}
