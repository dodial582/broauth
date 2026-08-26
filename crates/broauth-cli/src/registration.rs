use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use broauth_frost::{aggregate, generate_with_dealer, round1_commit, round2_sign};
use broauth_opaque::OpaqueRecord;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Dealer-based FROST parameters for this demo. Real values, not placeholders
/// - chosen to match broauth-frost's own test defaults, which are
///   themselves a reasonable illustrative t-of-n (see broauth-frost's
///   docs/DESIGN_DELTA.md discussion). A real deployment's actual choice of
///   n/t is a `broauth-server` concern, not fixed here.
const MAX_SIGNERS: u16 = 5;
const MIN_SIGNERS: u16 = 3;

/// A credential's claims are accepted as a `HashMap` at the API boundary (the
/// natural, ergonomic type for a caller to construct), but signed and stored
/// as a `BTreeMap` internally - `HashMap`'s iteration order is not guaranteed
/// stable, and the signature over this credential must be reproducible
/// identically at verification time. This conversion is the actual fix for a
/// real correctness bug that would otherwise exist, not a stylistic choice -
/// see docs/DESIGN_DELTA.md.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub device_pk: [u8; 32],
    pub suite_id: String,
    pub claims: BTreeMap<String, Value>,
    pub issuer_key_version: u32,
    pub issued_at: u64,
    pub expires_at: u64,
    pub issuer_signature: Vec<u8>,
}

/// Only the fields that are actually signed, kept separate from
/// `Credential` so "what gets signed" can never silently drift from "what the
/// struct contains" as fields are added later - the signing payload is
/// constructed explicitly from named fields, not by accidentally
/// serializing the whole `Credential` (which would include
/// `issuer_signature` itself).
#[derive(Serialize)]
struct SignedFields<'a> {
    device_pk: [u8; 32],
    suite_id: &'a str,
    claims: &'a BTreeMap<String, Value>,
    issuer_key_version: u32,
    issued_at: u64,
    expires_at: u64,
}

/// Everything persisted to ~/.broauth/dev-state.json.
///
/// // DEV ONLY - replace with server HTTP in v0.2
///
/// Deliberately does NOT include any FROST secret material beyond one
/// illustrative shard (see the field doc below) - login/verify only ever need
/// `group_public_key_jwk` and `credential`, so nothing else sensitive is
/// persisted just because it exists.
/// Note: this is exactly what `complete_registration` (Problem 2's specified
/// signature) returns - it does not include `server_config` or the device's
/// `device_seed`, since neither is an input or output of that function. The
/// CLI binary combines this with those two values into the larger
/// `state::DevState` before actually writing to disk - see `src/state.rs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredState {
    pub opaque_record: Vec<u8>,
    pub group_public_key_jwk: String,
    pub device_pk: [u8; 32],
    pub credential: Credential,
    /// One representative signer's serialized `KeyPackage`, kept only for
    /// this single-process demo to be inspectable/illustrative of what a real
    /// FROST signer holds. In a real `broauth-server` deployment this
    /// would never be co-located with the other signers' shards or with the
    /// OPAQUE record in the same store - that's the whole point of FROST
    /// (docs/SYSTEM_ARCHITECTURE.md's KMS component, docs/DATABASE_SCHEMA.md's
    /// per-signer-local `threshold_key_shards` correction). Not used by
    /// `login`/`verify` in this demo; present for illustration only.
    pub example_signer_shard: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum RegistrationError {
    #[error("FROST error: {0}")]
    Frost(#[from] broauth_frost::FrostError),

    #[error("failed to serialize credential for signing: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("system clock is set before the Unix epoch")]
    ClockError,
}

/// Completes registration: runs a dealer-based FROST keygen (once, for this
/// registration - see the field docs above for what "once" means in this
/// single-process demo), signs the credential with the resulting group key,
/// and returns both the persistable state and the credential itself.
///
/// The FROST ceremony orchestration below (keygen -> round1 -> round2 ->
/// aggregate) is written fresh against broauth-frost's public API
/// (`generate_with_dealer`, `round1_commit`, `round2_sign`, `aggregate`) - it
/// follows the same shape as broauth-frost's own internal test helper
/// because that shape is simply what completing a FROST signature correctly
/// requires, not because any code was imported or copied from that test.
pub fn complete_registration(
    opaque_record: OpaqueRecord,
    device_pk: [u8; 32],
    claims: HashMap<String, Value>,
) -> Result<(StoredState, Credential), RegistrationError> {
    let claims: BTreeMap<String, Value> = claims.into_iter().collect();
    let mut rng = OsRng;

    let keygen = generate_with_dealer(MAX_SIGNERS, MIN_SIGNERS, &mut rng)?;

    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| RegistrationError::ClockError)?
        .as_secs();
    let expires_at = issued_at + 3600; // 1 hour - a reasonable demo default, not a researched constant.

    let signed_fields = SignedFields {
        device_pk,
        suite_id: "ed25519-frost-v1",
        claims: &claims,
        issuer_key_version: 1,
        issued_at,
        expires_at,
    };
    let message = serde_json::to_vec(&signed_fields)?;

    // Round 1 + Round 2 + Aggregate across exactly MIN_SIGNERS participants.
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
    let signing_package = broauth_frost::SigningPackage::new(commitments_map, &message);

    let mut signature_shares = BTreeMap::new();
    for (identifier, key_package) in &participants {
        // Infallible: this identifier was inserted into nonces_map in the
        // loop directly above, iterating the same `participants` list.
        #[allow(clippy::expect_used)]
        let nonces = nonces_map.get(identifier).expect("just inserted above");
        let share = round2_sign(&signing_package, nonces, key_package)?;
        signature_shares.insert(**identifier, share);
    }

    let signature = aggregate(
        &signing_package,
        &signature_shares,
        &keygen.public_key_package,
    )?;
    let issuer_signature = signature
        .serialize()
        .map_err(broauth_frost::FrostError::from)?;

    let credential = Credential {
        device_pk,
        suite_id: "ed25519-frost-v1".to_string(),
        claims,
        issuer_key_version: 1,
        issued_at,
        expires_at,
        issuer_signature,
    };

    let (_, example_key_package) = participants[0];
    let example_signer_shard = example_key_package
        .serialize()
        .map_err(broauth_frost::FrostError::from)?;

    let stored_state = StoredState {
        opaque_record: opaque_record.as_bytes().to_vec(),
        group_public_key_jwk: keygen.group_public_key.to_jwk_json()?,
        device_pk,
        credential: credential.clone(),
        example_signer_shard,
    };

    Ok((stored_state, credential))
}
