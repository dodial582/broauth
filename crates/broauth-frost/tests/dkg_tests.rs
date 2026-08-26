//! Real distributed key generation correctness properties (RFC 9591's DKG
//! appendix, `frost_ed25519::keys::dkg`). This simulates the ceremony's
//! three rounds in-process (each "participant" is just a separate set of
//! local variables here) to prove the *cryptographic* protocol produces a
//! working threshold key with no single party ever holding the complete
//! private key at any point - the real network transport between actually
//! separate `broauth-signer` processes is a different, separately-tested
//! concern (see `broauth-signer`'s own tests).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use broauth_frost::{
    Identifier, KeyPackage, PublicKeyPackage, aggregate, dkg_part1, dkg_part2, dkg_part3,
    round1_commit, round2_sign,
};
use rand_core::OsRng;

const MAX_SIGNERS: u16 = 5;
const MIN_SIGNERS: u16 = 3;

/// Runs the full 3-round DKG ceremony for `max_signers` participants and
/// returns each participant's own `KeyPackage` plus the (identical for
/// everyone) `PublicKeyPackage`. No value returned from any intermediate
/// step - `part1`'s `SecretPackage`, `part2`'s `SecretPackage`, or any
/// `round2::Package` - is ever combined into, or exposes, the complete
/// issuer private key; only the final, independent `part3` call per
/// participant produces that participant's own long-lived share.
fn run_dkg_ceremony(
    max_signers: u16,
    min_signers: u16,
) -> BTreeMap<Identifier, (KeyPackage, PublicKeyPackage)> {
    let rng = OsRng;
    let identifiers: Vec<Identifier> = (1..=max_signers)
        .map(|i| Identifier::try_from(i).unwrap())
        .collect();

    // Round 1: every participant generates its own commitment + proof of
    // knowledge independently.
    let mut round1_secrets = BTreeMap::new();
    let mut round1_packages = BTreeMap::new();
    for &id in &identifiers {
        let (secret_package, package) = dkg_part1(id, max_signers, min_signers, rng).unwrap();
        round1_secrets.insert(id, secret_package);
        round1_packages.insert(id, package);
    }

    // Round 2: every participant processes every *other* participant's
    // round-1 package, producing one round-2 package addressed to each
    // other participant.
    let mut round2_secrets = BTreeMap::new();
    // outgoing[sender][recipient] = the package `sender` produced for `recipient`.
    let mut outgoing: BTreeMap<
        Identifier,
        BTreeMap<Identifier, frost_ed25519::keys::dkg::round2::Package>,
    > = BTreeMap::new();
    for &id in &identifiers {
        let others: BTreeMap<Identifier, _> = round1_packages
            .iter()
            .filter(|(other_id, _)| **other_id != id)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let secret_package = round1_secrets.remove(&id).unwrap();
        let (round2_secret, round2_outgoing) = dkg_part2(secret_package, &others).unwrap();
        round2_secrets.insert(id, round2_secret);
        outgoing.insert(id, round2_outgoing);
    }

    // Round 3: each participant collects the round-2 packages addressed
    // to *it* from every other participant, and finalizes.
    let mut results = BTreeMap::new();
    for &id in &identifiers {
        let received: BTreeMap<Identifier, _> = outgoing
            .iter()
            .filter(|(sender_id, _)| **sender_id != id)
            .map(|(sender_id, packages)| (*sender_id, packages.get(&id).unwrap().clone()))
            .collect();
        let others_round1: BTreeMap<Identifier, _> = round1_packages
            .iter()
            .filter(|(other_id, _)| **other_id != id)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let round2_secret = round2_secrets.get(&id).unwrap();
        let (key_package, public_key_package) =
            dkg_part3(round2_secret, &others_round1, &received).unwrap();
        results.insert(id, (key_package, public_key_package));
    }

    results
}

#[test]
fn dkg_produces_the_same_public_key_package_for_every_participant() {
    let results = run_dkg_ceremony(MAX_SIGNERS, MIN_SIGNERS);
    let first_public = results
        .values()
        .next()
        .unwrap()
        .1
        .verifying_key()
        .serialize()
        .unwrap();
    for (_, public_key_package) in results.values() {
        assert_eq!(
            public_key_package.verifying_key().serialize().unwrap(),
            first_public,
            "every participant must derive the identical group public key from a real DKG run"
        );
    }
}

#[test]
fn dkg_produces_a_working_threshold_signature() {
    let results = run_dkg_ceremony(MAX_SIGNERS, MIN_SIGNERS);
    let public_key_package = results.values().next().unwrap().1.clone();
    let key_packages: BTreeMap<Identifier, KeyPackage> =
        results.into_iter().map(|(id, (kp, _))| (id, kp)).collect();

    let message = b"issue credential via a real dkg-derived key";
    let mut rng = OsRng;
    let participants: Vec<_> = key_packages.iter().take(MIN_SIGNERS as usize).collect();

    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for (identifier, key_package) in &participants {
        let (nonces, commitments) = round1_commit(key_package, &mut rng);
        nonces_map.insert(**identifier, nonces);
        commitments_map.insert(**identifier, commitments);
    }
    let signing_package = frost_ed25519::SigningPackage::new(commitments_map, message);

    let mut signature_shares = BTreeMap::new();
    for (identifier, key_package) in &participants {
        let nonces = nonces_map.get(identifier).unwrap();
        let share = round2_sign(&signing_package, nonces, key_package).unwrap();
        signature_shares.insert(**identifier, share);
    }

    let signature = aggregate(&signing_package, &signature_shares, &public_key_package).unwrap();
    assert!(
        public_key_package
            .verifying_key()
            .verify(message, &signature)
            .is_ok(),
        "a signature produced by min_signers of the DKG-derived shares must verify against the DKG-derived group key"
    );
}

#[test]
fn dkg_part2_rejects_the_wrong_number_of_round1_packages() {
    let rng = OsRng;
    let id1 = Identifier::try_from(1u16).unwrap();
    let (secret_package, _) = dkg_part1(id1, MAX_SIGNERS, MIN_SIGNERS, rng).unwrap();

    // Only one other participant's package, when max_signers - 1 = 4 are
    // actually required - frost-ed25519's own count check must reject this.
    let id2 = Identifier::try_from(2u16).unwrap();
    let (_, package2) = dkg_part1(id2, MAX_SIGNERS, MIN_SIGNERS, rng).unwrap();
    let mut too_few = BTreeMap::new();
    too_few.insert(id2, package2);

    let result = dkg_part2(secret_package, &too_few);
    assert!(
        result.is_err(),
        "part2 must reject an incomplete set of round-1 packages rather than silently proceeding"
    );
}
