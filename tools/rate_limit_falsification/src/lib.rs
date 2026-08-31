//! In-memory model of the design proposed in
//! `docs/RATE_LIMITING_SECURITY_MODEL.md` / `docs/RATE_LIMITING_DECISIONS.md`
//! (revision 2), built to be attacked by the adversarial concurrent
//! simulations in `tests/`. This crate is not linked into the broauth
//! workspace and is not production code - it exists to falsify or
//! corroborate the proposed invariants *before* any real implementation
//! work, per this task's own instruction.
//!
//! Each primitive here mirrors the *semantics* the real Postgres-backed
//! implementation would need (atomic increment-and-check for counters,
//! atomic check-then-transition for the lock state machine), not its
//! storage mechanism - `std::sync::Mutex` here stands in for what a
//! `SELECT ... FOR UPDATE`/`INSERT ... ON CONFLICT DO UPDATE ... RETURNING`
//! statement guarantees in the real database. If a race can be produced
//! against this model despite that atomicity, the same race is a real
//! design flaw, not a storage-implementation detail - correctness here is
//! a genuine (if partial) falsification of the design itself.

use std::collections::HashMap;
use std::sync::Mutex;
use tokio::time::Instant;

/// Fixed-window counter, mirroring `RateLimitRepository::increment_and_get`.
/// One instance is shared across every bucket in a given dimension (the
/// real implementation uses one shared Postgres table for the same
/// reason: one lock domain per counter key, not one Mutex per key, which
/// would itself need external synchronization to create safely under
/// concurrent first-use).
pub struct FixedWindowCounters {
    start: Instant,
    counts: Mutex<HashMap<(String, u64), u64>>,
}

impl FixedWindowCounters {
    pub fn new(start: Instant) -> Self {
        Self {
            start,
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Atomically increments and returns the counter for the fixed window
    /// (of `window_secs`) containing `now`, keyed on `bucket`. Every
    /// caller past this point observes a strictly-consistent count for
    /// that (bucket, window) pair - no two calls can observe the same
    /// post-increment value, matching the real `RETURNING count` guarantee.
    pub fn incr_and_get(&self, bucket: &str, window_secs: u64, now: Instant) -> u64 {
        let elapsed = now.saturating_duration_since(self.start).as_secs();
        let window_index = elapsed / window_secs.max(1);
        let mut counts = self.counts.lock().expect("poisoned");
        let entry = counts.entry((bucket.to_string(), window_index)).or_insert(0);
        *entry += 1;
        *entry
    }

    /// Read-only, for test assertions - never used by the admission path
    /// itself (the real design never reads-then-decides separately from
    /// incrementing, precisely to avoid a TOCTOU window; see `enforce`'s
    /// existing doc comment in the real `rate_limit.rs`).
    pub fn peek(&self, bucket: &str, window_secs: u64, now: Instant) -> u64 {
        let elapsed = now.saturating_duration_since(self.start).as_secs();
        let window_index = elapsed / window_secs.max(1);
        let counts = self.counts.lock().expect("poisoned");
        *counts.get(&(bucket.to_string(), window_index)).unwrap_or(&0)
    }
}

/// One dimension's admission decision: increment first, decide after -
/// the same shape the real `enforce()` already uses, extended to however
/// many dimensions the hierarchical design adds. Returns `true` only if
/// this one dimension's own count is within its own limit; callers AND
/// every applicable dimension together for overall admission.
pub fn dimension_admits(
    counters: &FixedWindowCounters,
    bucket: &str,
    limit: u64,
    window_secs: u64,
    now: Instant,
) -> bool {
    counters.incr_and_get(bucket, window_secs, now) <= limit
}

/// Postgres-backed token bucket, standing in for the service-protection
/// layer's recommended replacement for the 60s fixed global window
/// (`docs/RATE_LIMITING_DECISIONS.md` §2/§3). Continuous refill, no
/// discrete window edge.
pub struct TokenBucket {
    capacity: f64,
    refill_per_sec: f64,
    state: Mutex<(f64, Instant)>,
}

impl TokenBucket {
    pub fn new(capacity: f64, refill_per_sec: f64, now: Instant) -> Self {
        Self {
            capacity,
            refill_per_sec,
            state: Mutex::new((capacity, now)),
        }
    }

    /// Atomically refills based on elapsed time, then consumes one token
    /// if available. Mirrors what a single `UPDATE ... SET tokens =
    /// LEAST(capacity, tokens + elapsed*rate) - 1 WHERE tokens >= 1
    /// RETURNING ...` would do atomically in Postgres.
    pub fn try_consume(&self, now: Instant) -> bool {
        let mut s = self.state.lock().expect("poisoned");
        let elapsed = now.saturating_duration_since(s.1).as_secs_f64();
        s.0 = (s.0 + elapsed * self.refill_per_sec).min(self.capacity);
        s.1 = now;
        if s.0 >= 1.0 {
            s.0 -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn tokens_now(&self, now: Instant) -> f64 {
        let mut s = self.state.lock().expect("poisoned");
        let elapsed = now.saturating_duration_since(s.1).as_secs_f64();
        let tokens = (s.0 + elapsed * self.refill_per_sec).min(self.capacity);
        s.0 = tokens;
        s.1 = now;
        tokens
    }
}

/// The two lockout policies compared in
/// `docs/RATE_LIMITING_DECISIONS.md` §4. `A` is the recommendation;
/// `B` is today's actual deployed behavior, kept here specifically to
/// serve as a positive control - a falsification harness that can't
/// reproduce a bug it's already proven to exist isn't trustworthy
/// evidence that a *new* design is free of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockPolicy {
    /// Success (a cryptographically valid proof) is unconditional -
    /// never gated by `locked`. Only the failure branch reads/sets it.
    ProofPriority,
    /// Today's real behavior: `locked` gates success too.
    StrictLockout,
}

#[derive(Debug, Default)]
struct LockState {
    fails: u32,
    locked: bool,
}

/// One account's (or one recovery-secret row's) lock state, mirroring
/// `users.failed_login_attempts`/`locked_until` or
/// `recovery_secrets.failed_attempts`/`permanently_locked`. A single
/// `Mutex` stands in for Postgres's row-level lock on that one row -
/// every real concurrent writer against the same account genuinely
/// serializes on it, same as here.
pub struct AccountLockout {
    state: Mutex<LockState>,
    max_fails: u32,
}

impl AccountLockout {
    pub fn new(max_fails: u32) -> Self {
        Self {
            state: Mutex::new(LockState::default()),
            max_fails,
        }
    }

    /// `valid` is the caller's cryptographic proof result - never
    /// self-asserted, always the output of an OPAQUE/`ct_eq` check
    /// upstream of this call, exactly mirroring the real handlers' own
    /// discipline. Returns `true` iff this attempt is treated as a
    /// successful authentication.
    pub fn attempt(&self, policy: LockPolicy, valid: bool) -> bool {
        let mut s = self.state.lock().expect("poisoned");
        match policy {
            LockPolicy::StrictLockout => {
                if s.locked {
                    return false;
                }
                if valid {
                    s.fails = 0;
                    s.locked = false;
                    true
                } else {
                    s.fails += 1;
                    if s.fails >= self.max_fails {
                        s.locked = true;
                    }
                    false
                }
            }
            LockPolicy::ProofPriority => {
                if valid {
                    s.fails = 0;
                    s.locked = false;
                    true
                } else {
                    s.fails += 1;
                    if s.fails >= self.max_fails {
                        s.locked = true;
                    }
                    false
                }
            }
        }
    }

    pub fn fails(&self) -> u32 {
        self.state.lock().expect("poisoned").fails
    }

    pub fn is_locked(&self) -> bool {
        self.state.lock().expect("poisoned").locked
    }
}

/// RL-008 model: the counter store as something that can fail mid-flight,
/// standing in for a severed/exhausted Postgres pool. Mirrors the real
/// design's actual choice (`rate_limit.rs`'s `enforce()`: a store error
/// maps to `Err(ServerError::Database(_))` -> `500`, never `next.run()`)
/// - `try_incr_and_get` returns `Err` instead of ever fabricating an
/// admission decision when the store reports unhealthy.
///
/// The health check and the increment share **one** lock, deliberately -
/// in the real system there is no separate "check then act" step at all,
/// the health signal and the increment are the *same* database round
/// trip (a query either returns a count or returns `sqlx::Error`, there
/// is no in-between). Modeling them as two independently-locked pieces
/// (an `AtomicBool` plus a separate `Mutex`) would introduce a TOCTOU
/// window the real system does not have, and any race found against that
/// looser model would be an artifact of the model, not a real finding -
/// exactly the kind of self-inflicted false result this task's own
/// instruction to falsify rigorously is meant to catch.
pub struct FallibleCounters {
    state: Mutex<(bool, HashMap<(String, u64), u64>)>,
    start: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub struct StoreDown;

impl FallibleCounters {
    pub fn new(start: Instant) -> Self {
        Self {
            state: Mutex::new((true, HashMap::new())),
            start,
        }
    }

    pub fn set_healthy(&self, healthy: bool) {
        self.state.lock().expect("poisoned").0 = healthy;
    }

    pub fn try_incr_and_get(&self, bucket: &str, window_secs: u64, now: Instant) -> Result<u64, StoreDown> {
        let mut s = self.state.lock().expect("poisoned");
        if !s.0 {
            return Err(StoreDown);
        }
        let elapsed = now.saturating_duration_since(self.start).as_secs();
        let window_index = elapsed / window_secs.max(1);
        let entry = s.1.entry((bucket.to_string(), window_index)).or_insert(0);
        *entry += 1;
        Ok(*entry)
    }
}
