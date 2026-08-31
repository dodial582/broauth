//! Correctness properties required before this crate is considered done (see
//! the design brief in docs/IMPL_STATUS.md).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use broauth_frost::{KeyGenOutput, aggregate, generate_with_dealer, round1_commit, round2_sign};
use rand_core::OsRng;

const MAX_SIGNERS: u16 = 5;
const MIN_SIGNERS: u16 = 3;
const MESSAGE: &[u8] = b"issue credential for user-1";

/// Runs a full signing round with exactly `participant_count` signers (taken
/// from `keygen`'s key packages in identifier order) and returns the
/// aggregated signature, or the first error encountered.
fn sign_with(
    keygen: &KeyGenOutput,
    participant_count: usize,
    message: &[u8],
) -> Result<frost_ed25519::Signature, broauth_frost::FrostError> {
    let mut rng = OsRng;
    let participants: Vec<_> = keygen.key_packages.iter().take(participant_count).collect();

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
        let share = round2_sign(&signing_package, nonces, key_package)?;
        signature_shares.insert(**identifier, share);
    }

    aggregate(
        &signing_package,
        &signature_shares,
        &keygen.public_key_package,
    )
}

#[test]
fn signing_requires_exactly_threshold_many_participants() {
    let mut rng = OsRng;
    let keygen = generate_with_dealer(MAX_SIGNERS, MIN_SIGNERS, &mut rng).unwrap();

    let below_threshold = sign_with(&keygen, (MIN_SIGNERS - 1) as usize, MESSAGE);
    assert!(
        below_threshold.is_err(),
        "signing with fewer than min_signers participants must fail"
    );

    let at_threshold = sign_with(&keygen, MIN_SIGNERS as usize, MESSAGE);
    assert!(
        at_threshold.is_ok(),
        "signing with exactly min_signers participants must succeed"
    );
}

/// Internal adversarial audit, Track 3: the threshold test above already
/// proves `min_signers - 1` participants fail, but a lone signer
/// (participant_count = 1) is the extreme case an attacker would actually
/// try first - "can one compromised signer alone forge a signature" - and
/// deserves its own explicit proof rather than being inferred from the
/// `min_signers - 1` case (which, at `MIN_SIGNERS = 3`, never actually
/// exercises the single-participant path).
#[test]
fn a_single_signer_alone_cannot_produce_a_valid_signature() {
    let mut rng = OsRng;
    let keygen = generate_with_dealer(MAX_SIGNERS, MIN_SIGNERS, &mut rng).unwrap();

    let lone_signer = sign_with(&keygen, 1, MESSAGE);
    assert!(
        lone_signer.is_err(),
        "a single signer's own share must never be sufficient to produce a valid group \
         signature, regardless of how small min_signers is configured"
    );
}

#[test]
fn verification_fails_if_the_signed_message_is_altered() {
    let mut rng = OsRng;
    let keygen = generate_with_dealer(MAX_SIGNERS, MIN_SIGNERS, &mut rng).unwrap();
    let signature = sign_with(&keygen, MIN_SIGNERS as usize, MESSAGE).unwrap();

    assert!(keygen.group_public_key.verify(MESSAGE, &signature).is_ok());
    assert!(
        keygen
            .group_public_key
            .verify(b"a different message entirely", &signature)
            .is_err(),
        "verification must fail against an altered message"
    );
}

#[test]
fn reused_nonces_return_err_rather_than_producing_a_signature() {
    // round2::sign itself requires the signing package to already contain at
    // least min_signers commitments (Error::IncorrectNumberOfCommitments if
    // not) - unrelated to nonce reuse. So this test needs a real, valid
    // multi-participant signing package, not a single-commitment one, or the
    // very first (legitimate) use would fail for the wrong reason.
    let mut rng = OsRng;
    let keygen = generate_with_dealer(MAX_SIGNERS, MIN_SIGNERS, &mut rng).unwrap();
    let participants: Vec<_> = keygen
        .key_packages
        .iter()
        .take(MIN_SIGNERS as usize)
        .collect();

    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for (identifier, key_package) in &participants {
        let (nonces, commitments) = round1_commit(key_package, &mut rng);
        nonces_map.insert(**identifier, nonces);
        commitments_map.insert(**identifier, commitments);
    }
    let signing_package = frost_ed25519::SigningPackage::new(commitments_map, MESSAGE);

    let (identifier, key_package) = participants[0];
    let nonces = nonces_map.get(identifier).unwrap();

    let first = round2_sign(&signing_package, nonces, key_package);
    assert!(first.is_ok(), "first use of these nonces must succeed");

    let second = round2_sign(&signing_package, nonces, key_package);
    assert!(
        matches!(second, Err(broauth_frost::FrostError::NonceAlreadyUsed)),
        "reusing the same nonces must return NonceAlreadyUsed, got {second:?}"
    );
}

#[test]
fn shards_from_different_key_groups_cannot_be_combined() {
    let mut rng = OsRng;
    let group_a = generate_with_dealer(MAX_SIGNERS, MIN_SIGNERS, &mut rng).unwrap();
    let group_b = generate_with_dealer(MAX_SIGNERS, MIN_SIGNERS, &mut rng).unwrap();

    // Round 1 commitments come entirely from group A's participants.
    let participants: Vec<_> = group_a
        .key_packages
        .iter()
        .take(MIN_SIGNERS as usize)
        .collect();
    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for (identifier, key_package) in &participants {
        let (nonces, commitments) = round1_commit(key_package, &mut rng);
        nonces_map.insert(**identifier, nonces);
        commitments_map.insert(**identifier, commitments);
    }
    let signing_package = frost_ed25519::SigningPackage::new(commitments_map, MESSAGE);

    // Round 2: every participant signs with group A's key package, EXCEPT
    // one, who signs using group B's key package for the same identifier -
    // simulating a shard from a different key group being substituted in.
    let mut signature_shares = BTreeMap::new();
    for (i, (identifier, key_package)) in participants.iter().enumerate() {
        let nonces = nonces_map.get(*identifier).unwrap();
        let key_package_to_use = if i == 0 {
            group_b.key_packages.get(identifier).expect(
                "group B was generated with the same IdentifierList::Default scheme, \
                 so the same identifiers exist in both groups",
            )
        } else {
            *key_package
        };
        if let Ok(share) = round2_sign(&signing_package, nonces, key_package_to_use) {
            signature_shares.insert(**identifier, share);
        }
    }

    let result = aggregate(
        &signing_package,
        &signature_shares,
        &group_a.public_key_package,
    );
    assert!(
        result.is_err(),
        "aggregating a signature share produced with a different key group's shard must fail"
    );
}

#[test]
fn group_public_key_serializes_to_valid_jwk_json() {
    let mut rng = OsRng;
    let keygen = generate_with_dealer(MAX_SIGNERS, MIN_SIGNERS, &mut rng).unwrap();

    let jwk_json = keygen.group_public_key.to_jwk_json().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&jwk_json).unwrap();

    assert_eq!(parsed["kty"], "OKP");
    assert_eq!(parsed["crv"], "Ed25519");
    let x = parsed["x"].as_str().expect("x must be a string");
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, x)
        .expect("x must be valid base64url");
    assert_eq!(decoded.len(), 32, "Ed25519 public keys are 32 bytes");
}
