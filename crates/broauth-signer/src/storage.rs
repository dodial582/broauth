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
    fs::write(path(secrets_dir), ciphertext)?;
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
