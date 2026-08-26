use std::collections::BTreeMap;

use frost_ed25519::Identifier;
use frost_ed25519::keys::dkg::{round1, round2};
use frost_ed25519::keys::{KeyPackage, PublicKeyPackage};
use rand_core::{CryptoRng, RngCore};

use crate::error::FrostError;

/// Round 1 of real distributed key generation (RFC 9591's DKG appendix;
/// `frost_ed25519::keys::dkg`'s own module docs: "generating FROST key
/// shares in a distributed manner, without a trusted dealer"). Unlike
/// `generate_with_dealer`, no single party - not even a coordinating
/// "dealer" - ever holds the complete issuer private key at any point,
/// not even momentarily. Each participant calls this independently; the
/// returned `round1::Package` is safe to broadcast to every other
/// participant in the clear (a public commitment plus a zero-knowledge
/// proof of knowledge, not secret material) - the returned
/// `round1::SecretPackage` must never leave this participant's own
/// process.
pub fn dkg_part1<R: RngCore + CryptoRng>(
    identifier: Identifier,
    max_signers: u16,
    min_signers: u16,
    rng: R,
) -> Result<(round1::SecretPackage, round1::Package), FrostError> {
    Ok(frost_ed25519::keys::dkg::part1(
        identifier,
        max_signers,
        min_signers,
        rng,
    )?)
}

/// Round 2. `round1_packages` must contain every *other* participant's
/// round-1 package (never this participant's own - `frost-ed25519`
/// itself rejects that case). Returns a `round2::SecretPackage` to keep
/// locally, and one `round2::Package` per other participant - **each one
/// contains a real secret key share meant for exactly that one recipient
/// and must never be sent to, or be readable by, anyone else, including
/// whatever process relays it** (see docs/DESIGN_DELTA.md: this is why
/// the coordinator relays these age-encrypted per recipient rather than
/// in the clear, unlike round 1's packages).
pub fn dkg_part2(
    secret_package: round1::SecretPackage,
    round1_packages: &BTreeMap<Identifier, round1::Package>,
) -> Result<(round2::SecretPackage, BTreeMap<Identifier, round2::Package>), FrostError> {
    Ok(frost_ed25519::keys::dkg::part2(
        secret_package,
        round1_packages,
    )?)
}

/// Round 3, the final step. `round2_packages` must contain the round-2
/// package this participant specifically received from each other
/// participant, already decrypted if round 2 was relayed age-encrypted.
/// Returns this participant's own long-lived `KeyPackage` (never shared
/// with anyone else, ever) and the `PublicKeyPackage` (identical for
/// every participant, safe to publish - this is what ends up in the
/// JWKS document).
pub fn dkg_part3(
    round2_secret_package: &round2::SecretPackage,
    round1_packages: &BTreeMap<Identifier, round1::Package>,
    round2_packages: &BTreeMap<Identifier, round2::Package>,
) -> Result<(KeyPackage, PublicKeyPackage), FrostError> {
    Ok(frost_ed25519::keys::dkg::part3(
        round2_secret_package,
        round1_packages,
        round2_packages,
    )?)
}
