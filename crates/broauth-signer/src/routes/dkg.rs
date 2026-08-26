use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use broauth_frost::{Identifier, KeyPackage, PublicKeyPackage, dkg_part1, dkg_part2, dkg_part3};
use serde::{Deserialize, Serialize};

use crate::auth::BearerAuth;
use crate::error::SignerError;
use crate::state::{DkgPhase, SignerState};
use crate::util::{b64_decode, b64_encode};

#[derive(Serialize)]
pub struct TransportKeyResponse {
    /// This signer's age X25519 public key for the *current process
    /// lifetime only* (`SignerState::dkg_transport_identity`) - public
    /// data, safe to relay through the coordinator to every other
    /// participant, same as a round-1 package.
    age_public_key: String,
}

/// `GET /dkg/transport-key`. Collected by the coordinator once per
/// participant before round 2, so every signer can encrypt its outgoing
/// round-2 packages to the right recipients (see `round2` below).
pub async fn transport_key(
    _auth: BearerAuth,
    State(state): State<Arc<SignerState>>,
) -> Json<TransportKeyResponse> {
    Json(TransportKeyResponse {
        age_public_key: state.transport_recipient().to_string(),
    })
}

#[derive(Serialize)]
pub struct Round1Response {
    package: String,
}

/// `POST /dkg/round1`. Generates this signer's own commitment and proof of
/// knowledge - no input needed, this signer already knows its own
/// identifier/max_signers/min_signers from its own startup configuration.
/// The returned package is public (safe to broadcast in the clear); the
/// paired `SecretPackage` never leaves this process.
pub async fn round1(
    _auth: BearerAuth,
    State(state): State<Arc<SignerState>>,
) -> Result<Json<Round1Response>, SignerError> {
    {
        let phase = state.dkg_lock();
        if !matches!(*phase, DkgPhase::NotStarted) {
            return Err(SignerError::DkgAlreadyComplete);
        }
    }

    let (secret_package, package) = dkg_part1(
        state.identifier,
        state.max_signers,
        state.min_signers,
        rand::rngs::OsRng,
    )?;
    let package_bytes = package
        .serialize()
        .map_err(|e| SignerError::Frost(broauth_frost::FrostError::from(e)))?;

    *state.dkg_lock() = DkgPhase::Round1Done(secret_package);

    Ok(Json(Round1Response {
        package: b64_encode(&package_bytes),
    }))
}

#[derive(Deserialize)]
pub struct Round2Request {
    /// Every *other* participant's round-1 package, keyed by their
    /// identifier, base64-encoded.
    round1_packages: BTreeMap<Identifier, String>,
    /// Every *other* participant's age transport public key (from their
    /// own `/dkg/transport-key`), keyed by their identifier - this signer
    /// encrypts each outgoing round-2 package to its specific recipient's
    /// key from this map before returning it, so the coordinator relaying
    /// the response can never read a real secret share in transit.
    recipient_transport_keys: BTreeMap<Identifier, String>,
}

#[derive(Serialize)]
pub struct Round2Response {
    /// One package per other participant, keyed by *recipient* identifier -
    /// each value is base64(age-ciphertext), age-encrypted to that
    /// specific recipient's own transport public key. The coordinator
    /// that relays this holds no matching identity and cannot decrypt any
    /// of it; only the named recipient can, in its own `round3` call.
    round2_packages: BTreeMap<Identifier, String>,
}

/// `POST /dkg/round2`.
pub async fn round2(
    _auth: BearerAuth,
    State(state): State<Arc<SignerState>>,
    Json(req): Json<Round2Request>,
) -> Result<Json<Round2Response>, SignerError> {
    let secret_package = {
        let mut phase = state.dkg_lock();
        match std::mem::replace(&mut *phase, DkgPhase::NotStarted) {
            DkgPhase::Round1Done(secret) => secret,
            other => {
                *phase = other;
                return Err(SignerError::DkgWrongPhase);
            }
        }
    };

    let mut round1_packages = BTreeMap::new();
    for (identifier, package_b64) in &req.round1_packages {
        let bytes = b64_decode(package_b64)?;
        let package = broauth_frost::dkg_round1::Package::deserialize(&bytes)
            .map_err(|e| SignerError::Frost(broauth_frost::FrostError::from(e)))?;
        round1_packages.insert(*identifier, package);
    }

    let (round2_secret, outgoing) = dkg_part2(secret_package, &round1_packages)?;

    let mut round2_packages = BTreeMap::new();
    for (recipient, package) in &outgoing {
        let bytes = package
            .serialize()
            .map_err(|e| SignerError::Frost(broauth_frost::FrostError::from(e)))?;
        let recipient_key_str = req.recipient_transport_keys.get(recipient).ok_or_else(|| {
            SignerError::Transport(format!(
                "no transport public key supplied for recipient {recipient:?}"
            ))
        })?;
        let recipient_key = age::x25519::Recipient::from_str(recipient_key_str)
            .map_err(|e| SignerError::Transport(format!("invalid recipient transport key: {e}")))?;
        let ciphertext = age::encrypt(&recipient_key, &bytes).map_err(|e| {
            SignerError::Transport(format!("failed to encrypt round2 package: {e}"))
        })?;
        round2_packages.insert(*recipient, b64_encode(&ciphertext));
    }

    *state.dkg_lock() = DkgPhase::Round2Done(round2_secret);

    Ok(Json(Round2Response { round2_packages }))
}

#[derive(Deserialize)]
pub struct Round3Request {
    /// The exact same set used in this signer's own round 2 call.
    round1_packages: BTreeMap<Identifier, String>,
    /// The round-2 package this signer specifically received *from* each
    /// other participant, keyed by *sender* identifier - base64(age-
    /// ciphertext) exactly as that sender's own `round2` returned it,
    /// relayed verbatim by the coordinator. This signer decrypts each one
    /// itself below, using its own transport identity - the coordinator
    /// never sees the plaintext.
    round2_packages: BTreeMap<Identifier, String>,
}

#[derive(Serialize)]
pub struct Round3Response {
    public_key_package: String,
}

/// `POST /dkg/round3`, the final step. On success this signer persists its
/// own `KeyPackage` (never sent anywhere) and can serve `/sign/*` from
/// then on - see `docs/DESIGN_DELTA.md` for the at-rest storage story
/// (GAP2, plaintext for now, encrypted in a follow-up change).
pub async fn round3(
    _auth: BearerAuth,
    State(state): State<Arc<SignerState>>,
    Json(req): Json<Round3Request>,
) -> Result<Json<Round3Response>, SignerError> {
    let round2_secret = {
        let mut phase = state.dkg_lock();
        match std::mem::replace(&mut *phase, DkgPhase::NotStarted) {
            DkgPhase::Round2Done(secret) => secret,
            other => {
                *phase = other;
                return Err(SignerError::DkgWrongPhase);
            }
        }
    };

    let mut round1_packages = BTreeMap::new();
    for (identifier, package_b64) in &req.round1_packages {
        let bytes = b64_decode(package_b64)?;
        let package = broauth_frost::dkg_round1::Package::deserialize(&bytes)
            .map_err(|e| SignerError::Frost(broauth_frost::FrostError::from(e)))?;
        round1_packages.insert(*identifier, package);
    }

    let mut round2_packages = BTreeMap::new();
    for (identifier, ciphertext_b64) in &req.round2_packages {
        let ciphertext = b64_decode(ciphertext_b64)?;
        let bytes = age::decrypt(state.transport_identity(), &ciphertext).map_err(|e| {
            SignerError::Transport(format!(
                "failed to decrypt round2 package from {identifier:?}: {e}"
            ))
        })?;
        let package = broauth_frost::dkg_round2::Package::deserialize(&bytes)
            .map_err(|e| SignerError::Frost(broauth_frost::FrostError::from(e)))?;
        round2_packages.insert(*identifier, package);
    }

    let (key_package, public_key_package): (KeyPackage, PublicKeyPackage) =
        dkg_part3(&round2_secret, &round1_packages, &round2_packages)?;

    crate::storage::save_key_package(
        &state.secrets_dir,
        &key_package,
        &public_key_package,
        state.at_rest_identity(),
    )
    .map_err(|e| SignerError::Internal(format!("failed to persist key package: {e}")))?;

    let public_bytes = public_key_package
        .serialize()
        .map_err(|e| SignerError::Frost(broauth_frost::FrostError::from(e)))?;

    state.set_completed_key(key_package, public_key_package);
    *state.dkg_lock() = DkgPhase::Complete;

    Ok(Json(Round3Response {
        public_key_package: b64_encode(&public_bytes),
    }))
}
