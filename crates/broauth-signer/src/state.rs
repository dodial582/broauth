use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use broauth_frost::{
    Identifier, KeyPackage, PublicKeyPackage, SigningNonces, dkg_round1, dkg_round2,
};
use uuid::Uuid;

use crate::error::SignerError;

/// This signer's own progress through the one-time DKG bootstrap ceremony.
/// Exactly one of these ever happens per signer's lifetime - unlike signing
/// ceremonies (steady-state, many per day, tracked per `ceremony_id` in
/// `SignerState::signing_nonces`), DKG has no concurrent-ceremony concept
/// at all, so a single `Mutex<DkgPhase>` is the whole state machine.
pub enum DkgPhase {
    NotStarted,
    Round1Done(dkg_round1::SecretPackage),
    Round2Done(dkg_round2::SecretPackage),
    Complete,
}

/// Held by exactly one process. `key_package` is `None` until DKG's round 3
/// completes (or an existing one is loaded from disk at startup) - no
/// `/sign/*` endpoint can produce anything before that, structurally, since
/// every signing handler goes through `key_package()` below.
pub struct SignerState {
    pub identifier: Identifier,
    pub max_signers: u16,
    pub min_signers: u16,
    pub bearer_token: String,
    pub secrets_dir: PathBuf,

    pub dkg: Mutex<DkgPhase>,
    key_package: Mutex<Option<KeyPackage>>,
    public_key_package: Mutex<Option<PublicKeyPackage>>,

    /// A fresh, ceremony-scoped X25519 identity generated at process
    /// startup and held only in memory - **not** the same key GAP2's
    /// at-rest encryption uses, and never persisted. Its sole job is
    /// confidentiality for this signer's own outgoing DKG round-2
    /// packages: each is a real secret share meant for exactly one other
    /// participant, and the coordinator that relays it must not be able
    /// to read it. Since `DkgPhase` is itself never persisted (a DKG
    /// ceremony must complete within one process lifetime or restart from
    /// scratch), there is no correctness reason for this key to survive a
    /// restart either.
    dkg_transport_identity: age::x25519::Identity,

    /// This process's at-rest encryption identity (`age_identity::load_identity`,
    /// `BROAUTH_AGE_IDENTITY`/`BROAUTH_AGE_IDENTITY_FILE`) - unlike
    /// `dkg_transport_identity`, this one *is* meant to persist across
    /// restarts (it's how `storage::load_key_package` decrypts what a
    /// prior process instance wrote), so it comes from the operator, not
    /// a fresh `generate()` call.
    at_rest_identity: age::x25519::Identity,

    /// In-memory only, matching `broauth-server`'s own `JtiReplayCache`/
    /// `FlowCorrelation` pattern: nonces for an in-flight signing ceremony
    /// must never survive a process restart (they're single-use and tied
    /// to a specific round-1 commitment already sent out), so there is
    /// deliberately no persistence path for this map at all.
    signing_nonces: Mutex<PendingNonces<SigningNonces>>,
}

impl SignerState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identifier: Identifier,
        max_signers: u16,
        min_signers: u16,
        bearer_token: String,
        secrets_dir: PathBuf,
        loaded_key_package: Option<KeyPackage>,
        loaded_public_key_package: Option<PublicKeyPackage>,
        at_rest_identity: age::x25519::Identity,
    ) -> Self {
        let dkg = if loaded_key_package.is_some() {
            DkgPhase::Complete
        } else {
            DkgPhase::NotStarted
        };
        Self {
            identifier,
            max_signers,
            min_signers,
            bearer_token,
            secrets_dir,
            dkg: Mutex::new(dkg),
            key_package: Mutex::new(loaded_key_package),
            public_key_package: Mutex::new(loaded_public_key_package),
            dkg_transport_identity: age::x25519::Identity::generate(),
            at_rest_identity,
            signing_nonces: Mutex::new(PendingNonces::new(
                SIGNING_NONCE_TTL,
                MAX_PENDING_CEREMONIES,
            )),
        }
    }

    /// This signer's public transport key for the current process
    /// lifetime - safe to hand to the coordinator and relay to every other
    /// participant, exactly like a round-1 package.
    pub fn transport_recipient(&self) -> age::x25519::Recipient {
        self.dkg_transport_identity.to_public()
    }

    pub(crate) fn transport_identity(&self) -> &age::x25519::Identity {
        &self.dkg_transport_identity
    }

    pub(crate) fn at_rest_identity(&self) -> &age::x25519::Identity {
        &self.at_rest_identity
    }

    #[allow(clippy::expect_used)]
    pub fn dkg_lock(&self) -> std::sync::MutexGuard<'_, DkgPhase> {
        self.dkg.lock().expect("dkg state mutex poisoned")
    }

    #[allow(clippy::expect_used)]
    pub fn set_completed_key(&self, key_package: KeyPackage, public_key_package: PublicKeyPackage) {
        *self.key_package.lock().expect("key package mutex poisoned") = Some(key_package);
        *self
            .public_key_package
            .lock()
            .expect("public key package mutex poisoned") = Some(public_key_package);
    }

    #[allow(clippy::expect_used)]
    pub fn key_package(&self) -> Result<KeyPackage, SignerError> {
        self.key_package
            .lock()
            .expect("key package mutex poisoned")
            .clone()
            .ok_or(SignerError::NoKeyPackage)
    }

    #[allow(clippy::expect_used)]
    pub fn public_key_package(&self) -> Option<PublicKeyPackage> {
        self.public_key_package
            .lock()
            .expect("public key package mutex poisoned")
            .clone()
    }

    #[allow(clippy::expect_used)]
    pub fn insert_signing_nonces(
        &self,
        ceremony_id: Uuid,
        nonces: SigningNonces,
    ) -> Result<(), SignerError> {
        self.signing_nonces
            .lock()
            .expect("signing nonces mutex poisoned")
            .insert(ceremony_id, nonces, Instant::now())
            .map_err(|error| match error {
                PendingNoncesInsertError::Full => SignerError::Busy,
                PendingNoncesInsertError::Duplicate => SignerError::DuplicateCeremony,
            })
    }

    #[allow(clippy::expect_used)]
    pub fn take_signing_nonces(&self, ceremony_id: Uuid) -> Option<SigningNonces> {
        self.signing_nonces
            .lock()
            .expect("signing nonces mutex poisoned")
            .take(ceremony_id, Instant::now())
    }
}

/// How long round-1 nonces wait for round 2. The coordinator bounds each
/// signer request at 5 s (`broauth-server`'s `SIGNER_REQUEST_TIMEOUT`) and runs
/// round 2 immediately after round 1, so a live ceremony finishes in seconds;
/// anything older was abandoned.
pub const SIGNING_NONCE_TTL: Duration = Duration::from_secs(60);

/// Ceremonies that may await round 2 at once. Far above real concurrency (one
/// ceremony per credential or ID token signed), and small enough that a flood
/// of round-1 calls costs a bounded few megabytes rather than unbounded memory.
pub const MAX_PENDING_CEREMONIES: usize = 10_000;

/// Round-1 nonces awaiting round 2, bounded in time and space
/// (`tests/pending_nonces_tests.rs`). It replaced an unbounded `HashMap` with
/// no expiry, in which every abandoned ceremony (a participant failing round 2,
/// a coordinator crash between rounds, a round-1 loop by a bearer-token holder)
/// leaked an entry for the life of the process.
///
/// Expired entries are never returned. The matching entry is removed on a
/// retry after its TTL; other expired entries are swept only when the store
/// is full, so the common path stays O(1).
pub struct PendingNonces<V> {
    entries: HashMap<Uuid, (Instant, V)>,
    ttl: Duration,
    capacity: usize,
}

/// Why a round-1 nonce insertion was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum PendingNoncesInsertError {
    Full,
    Duplicate,
}

impl<V> PendingNonces<V> {
    pub fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            capacity,
        }
    }

    pub fn insert(
        &mut self,
        id: Uuid,
        value: V,
        now: Instant,
    ) -> Result<(), PendingNoncesInsertError> {
        if let Some((at, _)) = self.entries.get(&id) {
            if now.saturating_duration_since(*at) <= self.ttl {
                return Err(PendingNoncesInsertError::Duplicate);
            }
            self.entries.remove(&id);
        }
        if self.entries.len() >= self.capacity {
            let ttl = self.ttl;
            self.entries
                .retain(|_, (at, _)| now.saturating_duration_since(*at) <= ttl);
        }
        if self.entries.len() >= self.capacity {
            return Err(PendingNoncesInsertError::Full);
        }
        self.entries.insert(id, (now, value));
        Ok(())
    }

    /// Removes the entry whatever its age, so an expired one is also gone.
    pub fn take(&mut self, id: Uuid, now: Instant) -> Option<V> {
        let (at, value) = self.entries.remove(&id)?;
        (now.saturating_duration_since(at) <= self.ttl).then_some(value)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
