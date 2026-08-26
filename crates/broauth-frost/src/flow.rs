use std::collections::BTreeMap;

use frost_ed25519::keys::{IdentifierList, KeyPackage, PublicKeyPackage};
use frost_ed25519::round2::SignatureShare;
use frost_ed25519::{Identifier, Signature, SigningPackage};
use rand_core::{CryptoRng, RngCore};

use crate::error::FrostError;
use crate::key::GroupPublicKey;
use crate::nonces::SigningNonces;

pub struct KeyGenOutput {
    pub key_packages: BTreeMap<Identifier, KeyPackage>,
    pub group_public_key: GroupPublicKey,
    pub public_key_package: PublicKeyPackage,
}

/// Dealer-based key generation: splits a fresh issuer key into `max_signers`
/// shares, `min_signers` of which are required to produce a signature. No
/// single share reconstructs the issuer key on its own.
pub fn generate_with_dealer<R: RngCore + CryptoRng>(
    max_signers: u16,
    min_signers: u16,
    rng: &mut R,
) -> Result<KeyGenOutput, FrostError> {
    let (shares, public_key_package) = frost_ed25519::keys::generate_with_dealer(
        max_signers,
        min_signers,
        IdentifierList::Default,
        rng,
    )?;

    let mut key_packages = BTreeMap::new();
    for (identifier, share) in shares {
        let key_package = KeyPackage::try_from(share)?;
        key_packages.insert(identifier, key_package);
    }

    Ok(KeyGenOutput {
        key_packages,
        group_public_key: GroupPublicKey::new(*public_key_package.verifying_key()),
        public_key_package,
    })
}

/// Round 1, performed once by each participating signer.
pub fn round1_commit<R: RngCore + CryptoRng>(
    key_package: &KeyPackage,
    rng: &mut R,
) -> (SigningNonces, frost_ed25519::round1::SigningCommitments) {
    let (nonces, commitments) = frost_ed25519::round1::commit(key_package.signing_share(), rng);
    (SigningNonces::new(nonces), commitments)
}

/// Round 2, performed once by each of the (at least `min_signers`)
/// participants selected by the coordinator. Returns `Err(NonceAlreadyUsed)`
/// instead of a signature share if these nonces were already used.
pub fn round2_sign(
    signing_package: &SigningPackage,
    nonces: &SigningNonces,
    key_package: &KeyPackage,
) -> Result<SignatureShare, FrostError> {
    nonces.mark_used()?;
    let share = frost_ed25519::round2::sign(signing_package, nonces.inner(), key_package)?;
    Ok(share)
}

/// Aggregates signature shares from at least `min_signers` participants into
/// the final group signature. Fails if fewer than `min_signers` shares are
/// present, or if any share doesn't verify against its signer's share of the
/// group key.
pub fn aggregate(
    signing_package: &SigningPackage,
    signature_shares: &BTreeMap<Identifier, SignatureShare>,
    public_key_package: &PublicKeyPackage,
) -> Result<Signature, FrostError> {
    let signature =
        frost_ed25519::aggregate(signing_package, signature_shares, public_key_package)?;
    Ok(signature)
}
