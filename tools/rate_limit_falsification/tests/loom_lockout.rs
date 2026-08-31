//! Exhaustive-interleaving falsification of the lockout state machine
//! (`docs/RATE_LIMITING_SECURITY_MODEL.md` §5, `docs/RATE_LIMITING_DECISIONS.md`
//! §4). `loom` re-executes the model under every legal thread
//! interleaving it can find (bounded, but exhaustive within that bound) -
//! stronger evidence than the Monte Carlo sampling in
//! `tests/adversarial_sim.rs`, at the cost of only tolerating a very
//! small model (loom's state space grows combinatorially with every
//! atomic operation).
//!
//! This file deliberately does NOT depend on `rate_limit_falsification`'s
//! own `lib.rs` - loom requires every synchronization primitive in the
//! model to be `loom::sync::*`, not `std::sync::*`, so the state machine
//! is reimplemented here against loom's types. It is a handful of lines;
//! duplicating it for isolation is clearer than threading `#[cfg(loom)]`
//! through the shared library for a one-file consumer.
//!
//! Run with: `RUSTFLAGS="--cfg loom" cargo test --release --test loom_lockout`
//! (release mode matters - loom's exploration is CPU-heavy).

use loom::sync::Mutex;
use loom::thread;

/// Deliberately smaller than the real `MAX_FAILED_LOGIN_ATTEMPTS`/
/// `MAX_RECOVERY_ATTEMPTS` (5) - kept equal to the number of attacker
/// operations each harness below actually issues (2), so the lock
/// threshold is reachable within the modeled interleaving at all. This
/// value found a real bug in this harness on first run: with the
/// attacker's operation count left at 2 but this constant left at the
/// production value of 5, the lock could never trip in the model, so
/// `strict_lockout_positive_control_loom_finds_the_known_bug` failed to
/// find its counterexample - not because the bug doesn't exist (the
/// Monte Carlo test in `tests/adversarial_sim.rs` independently proves it
/// does, 52/500 trials), but because the model couldn't reach the state
/// where it manifests. The state-machine *logic* being verified here
/// (does a lock, once tripped, gate the success branch or not) does not
/// depend on the specific threshold number, so a smaller, model-reachable
/// threshold is the correct choice for exhaustive checking, not a
/// weakening of what's being proven.
const MAX_FAILS: u32 = 2;

#[derive(Default, Clone, Copy)]
struct LockState {
    fails: u32,
    locked: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    ProofPriority,
    StrictLockout,
}

fn attempt(row: &Mutex<LockState>, policy: Policy, valid: bool) -> bool {
    let mut s = row.lock().unwrap();
    match policy {
        Policy::StrictLockout => {
            if s.locked {
                return false;
            }
            if valid {
                s.fails = 0;
                s.locked = false;
                true
            } else {
                s.fails += 1;
                if s.fails >= MAX_FAILS {
                    s.locked = true;
                }
                false
            }
        }
        Policy::ProofPriority => {
            if valid {
                s.fails = 0;
                s.locked = false;
                true
            } else {
                s.fails += 1;
                if s.fails >= MAX_FAILS {
                    s.locked = true;
                }
                false
            }
        }
    }
}

/// The core falsification attempt for RL-003: under every interleaving
/// loom can find between an attacker driving the account to
/// `MAX_FAILS` failures and the real owner's single valid attempt, does
/// the owner's attempt ever get rejected? `loom::model` panics (failing
/// the test) the instant ANY explored interleaving violates the
/// assertion - a single counterexample is enough to falsify the design.
#[test]
fn proof_priority_never_rejects_the_owners_valid_attempt() {
    loom::model(|| {
        let row = loom::sync::Arc::new(Mutex::new(LockState::default()));

        let row2 = row.clone();
        let attacker = thread::spawn(move || {
            // Two concurrent failing attempts is already enough for loom
            // to explore every interesting interleaving against the
            // owner's single call below (loom's state space is
            // combinatorial in operation count - kept intentionally
            // small; MAX_FAILS-worth of *sequential* fails from one
            // thread plus the owner's one call from another already
            // covers "owner attempts before/mid-way/after the lock trips").
            attempt(&row2, Policy::ProofPriority, false);
            attempt(&row2, Policy::ProofPriority, false);
        });

        let owner_admitted = attempt(&row, Policy::ProofPriority, true);

        attacker.join().unwrap();

        assert!(
            owner_admitted,
            "FALSIFIED: proof-priority rejected a cryptographically valid \
             attempt under some interleaving with concurrent attacker failures"
        );
    });
}

/// Positive control, required methodologically: if this harness cannot
/// reproduce the *known, already-proven-live* bug in today's deployed
/// policy, it isn't trustworthy evidence that the new policy is free of
/// it either. `loom::model` is expected to panic here - the test
/// asserts that it does, by catching the panic and treating a panic as
/// this test's own success (loom found the real counterexample).
#[test]
fn strict_lockout_positive_control_loom_finds_the_known_bug() {
    let result = std::panic::catch_unwind(|| {
        loom::model(|| {
            let row = loom::sync::Arc::new(Mutex::new(LockState::default()));

            let row2 = row.clone();
            let attacker = thread::spawn(move || {
                attempt(&row2, Policy::StrictLockout, false);
                attempt(&row2, Policy::StrictLockout, false);
            });

            let owner_admitted = attempt(&row, Policy::StrictLockout, true);

            attacker.join().unwrap();

            assert!(
                owner_admitted,
                "expected: strict lockout can reject a valid attempt under interleaving"
            );
        });
    });

    assert!(
        result.is_err(),
        "positive control failed: loom did NOT find the known strict-lockout \
         bug it was expected to find, so this harness cannot be trusted to \
         have meaningfully exercised proof-priority above either"
    );
}

/// RL-007 (concurrency correctness) applied to the state machine layer
/// specifically, not just the raw counter: two concurrent attacker
/// failures against the same account must never lose an update or leave
/// the row in a self-contradictory state, under every interleaving.
#[test]
fn concurrent_failures_never_lose_an_update_or_double_apply() {
    loom::model(|| {
        let row = loom::sync::Arc::new(Mutex::new(LockState::default()));

        let row2 = row.clone();
        let t1 = thread::spawn(move || {
            attempt(&row2, Policy::ProofPriority, false);
        });
        let row3 = row.clone();
        let t2 = thread::spawn(move || {
            attempt(&row3, Policy::ProofPriority, false);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let final_state = row.lock().unwrap();
        assert_eq!(
            final_state.fails, 2,
            "FALSIFIED: lost update - two concurrent failures did not both apply"
        );
    });
}

/// The recovery-specific fix (`docs/RATE_LIMITING_DECISIONS.md` §4):
/// verifying the secret before checking `permanently_locked` must, under
/// every interleaving with concurrent wrong-guess traffic reaching the
/// lock threshold, still let the true secret holder through. Same model,
/// named for the recovery context specifically since that endpoint's
/// current real code checks the lock flag *first* - this test is the
/// falsification target for the corrected ordering, not the bug.
#[test]
fn recovery_secret_verified_before_lock_check_never_rejects_the_true_secret() {
    loom::model(|| {
        let row = loom::sync::Arc::new(Mutex::new(LockState::default()));

        let row2 = row.clone();
        let attacker = thread::spawn(move || {
            attempt(&row2, Policy::ProofPriority, false);
            attempt(&row2, Policy::ProofPriority, false);
        });

        let owner_admitted = attempt(&row, Policy::ProofPriority, true);

        attacker.join().unwrap();

        assert!(
            owner_admitted,
            "FALSIFIED: correct recovery secret was rejected under some \
             interleaving with concurrent wrong-guess traffic"
        );
    });
}
