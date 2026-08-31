//! Monte Carlo adversarial + legitimate-user concurrent simulations
//! against the in-memory model in `src/lib.rs`. Complements
//! `tests/loom_lockout.rs`'s exhaustive interleaving proof with real
//! multi-threaded OS-level concurrency (genuine scheduler/memory-system
//! nondeterminism a deterministic model checker doesn't exercise) and
//! with system-level, many-actor, time-extended scenarios loom's small
//! bounded state space cannot practically cover.
//!
//! Every test states, in its own doc comment, which invariant it attempts
//! to falsify, and includes the corresponding *legitimate-user* case
//! alongside the attack case, per this task's own instruction that a
//! design passes only when both have been demonstrated.

use std::collections::HashMap;
use std::sync::Arc;

use rand::Rng;
use rate_limit_falsification::{
    AccountLockout, FallibleCounters, FixedWindowCounters, LockPolicy, TokenBucket, dimension_admits,
};
use tokio::time::{Duration, Instant, advance, sleep};

/// RL-001 (actor fairness): a 300-source botnet, each individually
/// compliant with its own per-IP limit, running concurrently with 20
/// distinct legitimate actors on the same route. Falsification target:
/// does any legitimate actor's own per-IP counter get corrupted by
/// cross-contamination from the other 319 concurrently-written distinct
/// keys in the same shared counter store, under real multi-threaded
/// access? (Disjointness *by construction* is the design's claim -
/// this test attacks the *implementation* of that construction, not just
/// asserts the claim.)
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn hierarchical_ip_counters_are_not_cross_contaminated_under_a_botnet() {
    let counters = Arc::new(FixedWindowCounters::new(Instant::now()));
    let mut handles = Vec::new();

    // 300-source botnet, 4 requests each - individually compliant with a
    // per-IP limit of 5.
    for i in 0..300u32 {
        let counters = counters.clone();
        handles.push(tokio::spawn(async move {
            let ip = format!("botnet-{i}");
            for _ in 0..4 {
                dimension_admits(&counters, &format!("login:/start:{ip}"), 5, 60, Instant::now());
            }
        }));
    }

    // 20 distinct legitimate actors, a random request count each - the
    // coexistence case.
    let mut expected: HashMap<String, u64> = HashMap::new();
    for i in 0..20u32 {
        let n = rand::rng().random_range(1..=5u64);
        expected.insert(format!("legit-{i}"), n);
        let counters = counters.clone();
        handles.push(tokio::spawn(async move {
            let ip = format!("legit-{i}");
            for _ in 0..n {
                dimension_admits(&counters, &format!("login:/start:{ip}"), 5, 60, Instant::now());
            }
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    for (ip, n) in expected {
        let observed = counters.peek(&format!("login:/start:{ip}"), 60, Instant::now());
        assert_eq!(
            observed, n,
            "FALSIFIED: legitimate actor {ip}'s own counter was corrupted by \
             concurrent botnet traffic under real multi-threaded access \
             (expected {n}, observed {observed})"
        );
    }
}

/// RL-001/RL-003: distributed credential stuffing against ONE named
/// account, from 200 distinct IPs, each sending exactly one wrong-password
/// attempt - individually invisible to any per-IP counter (1 out of a
/// 5-request budget each). Falsification target: does the account
/// dimension (the one dimension not multipliable by IP rotation) still
/// correctly aggregate all 200 attempts under genuine concurrent
/// multi-threaded writes to one shared row, and lock at the configured
/// threshold - proving it catches what the per-IP dimension structurally
/// cannot (`docs/RATE_LIMITING_SECURITY_MODEL.md` §4 "Credential
/// stuffing")?
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn account_dimension_catches_distributed_credential_stuffing_ip_dimension_cannot() {
    let account = Arc::new(AccountLockout::new(5));
    let per_ip_counters = Arc::new(FixedWindowCounters::new(Instant::now()));
    let mut handles = Vec::new();

    for i in 0..200u32 {
        let account = account.clone();
        let per_ip = per_ip_counters.clone();
        handles.push(tokio::spawn(async move {
            let ip = format!("stuffer-{i}");
            let ip_ok = dimension_admits(&per_ip, &format!("login:/finish:{ip}"), 5, 60, Instant::now());
            account.attempt(LockPolicy::ProofPriority, false);
            ip_ok
        }));
    }

    let mut any_ip_individually_rejected = false;
    for h in handles {
        if !h.await.unwrap() {
            any_ip_individually_rejected = true;
        }
    }

    assert!(
        !any_ip_individually_rejected,
        "test setup invariant broken: every attacker IP should individually \
         be within its own 5-request budget"
    );
    assert_eq!(
        account.fails(),
        200,
        "FALSIFIED: lost updates - the account-level counter did not \
         correctly aggregate all 200 concurrent, distinct-IP writes"
    );
    assert!(
        account.is_locked(),
        "FALSIFIED: 200 distributed wrong-password attempts against one \
         account, none individually caught by any per-IP counter, failed \
         to trigger the account-level protection at all"
    );
}

/// RL-003, Monte Carlo complement to `loom_lockout.rs`'s exhaustive
/// proof: real OS-thread races (not a deterministic model checker) over
/// many trials, with randomized jitter to widen the interleaving window.
/// Runs both policies as a matched pair each trial - the StrictLockout
/// half is the positive control (this harness must show it can still
/// reproduce the live, real bug, or the ProofPriority result below isn't
/// trustworthy evidence).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn owner_succeeds_under_concurrent_attack_across_many_randomized_trials() {
    const TRIALS: u32 = 500;
    let mut proof_priority_owner_rejections = 0u32;
    let mut strict_lockout_owner_rejections = 0u32;

    for _ in 0..TRIALS {
        for (policy, counter) in [
            (LockPolicy::ProofPriority, &mut proof_priority_owner_rejections),
            (LockPolicy::StrictLockout, &mut strict_lockout_owner_rejections),
        ] {
            let account = Arc::new(AccountLockout::new(5));
            let mut handles = Vec::new();
            for _ in 0..5 {
                let account = account.clone();
                handles.push(tokio::spawn(async move {
                    let jitter = rand::rng().random_range(0..500);
                    sleep(Duration::from_micros(jitter)).await;
                    account.attempt(policy, false);
                }));
            }
            let owner_account = account.clone();
            let owner_jitter = rand::rng().random_range(0..500);
            let owner_handle = tokio::spawn(async move {
                sleep(Duration::from_micros(owner_jitter)).await;
                owner_account.attempt(policy, true)
            });

            for h in handles {
                h.await.unwrap();
            }
            let owner_admitted = owner_handle.await.unwrap();
            if !owner_admitted {
                *counter += 1;
            }
        }
    }

    println!(
        "owner rejections over {TRIALS} trials - ProofPriority: {proof_priority_owner_rejections}, StrictLockout: {strict_lockout_owner_rejections}"
    );

    assert_eq!(
        proof_priority_owner_rejections, 0,
        "FALSIFIED: proof-priority rejected the real owner in \
         {proof_priority_owner_rejections}/{TRIALS} randomized concurrent trials"
    );
    assert!(
        strict_lockout_owner_rejections > 0,
        "positive control failed: strict lockout (today's real behavior) \
         did not reproduce its own known bug in {TRIALS} trials - this \
         harness's jitter/scheduling may not be exercising the race at all, \
         which would make the ProofPriority result above untrustworthy"
    );
}

/// The legitimate-coexistence case for the IP dimension, explicitly
/// requested as its own criterion ("false positives"): K genuinely
/// distinct legitimate users sharing one NAT IP, doing ordinary
/// (non-attack) usage. This is a KNOWN, disclosed trade-off
/// (`docs/RATE_LIMITING_SECURITY_MODEL.md` §4 "NAT/shared IPs") - this
/// test's role is to quantify it with a real number, not to demand it
/// pass a binary threshold the design was never claimed to meet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nat_shared_ip_false_positive_rate_is_quantified_not_hidden() {
    let counters = Arc::new(FixedWindowCounters::new(Instant::now()));
    const LEGIT_USERS: u32 = 10;
    const PER_IP_LIMIT: u64 = 5;
    let shared_ip = "office-nat";

    let mut handles = Vec::new();
    for _ in 0..LEGIT_USERS {
        let counters = counters.clone();
        handles.push(tokio::spawn(async move {
            dimension_admits(&counters, &format!("default:/me:{shared_ip}"), PER_IP_LIMIT, 60, Instant::now())
        }));
    }
    let mut admitted = 0u32;
    for h in handles {
        if h.await.unwrap() {
            admitted += 1;
        }
    }
    let false_positives = LEGIT_USERS - admitted;
    println!(
        "NAT false-positive quantification: {LEGIT_USERS} distinct legitimate \
         users behind one IP, limit {PER_IP_LIMIT}/window -> {false_positives} \
         wrongly rejected this window"
    );
    assert_eq!(
        false_positives,
        LEGIT_USERS.saturating_sub(PER_IP_LIMIT as u32),
        "model sanity check: observed collision count should match the \
         arithmetic prediction exactly"
    );
}

/// RL-002: comparing recovery latency (attack case: sustained overload;
/// legitimate case: a real user's first request the instant the attack
/// stops) between today's 60s fixed window and the proposed token
/// bucket, using paused virtual time to compress minutes into a fast test.
#[tokio::test(start_paused = true)]
async fn token_bucket_recovers_far_faster_than_a_fixed_window_after_an_attack_stops() {
    let start = Instant::now();
    let fixed = Arc::new(FixedWindowCounters::new(start));
    let bucket = Arc::new(TokenBucket::new(50.0, 50.0 / 60.0, start));

    // Attack: saturate both mechanisms near the start of a window/at
    // near-empty tokens.
    for _ in 0..51 {
        dimension_admits(&fixed, "shared-global-bucket", 50, 60, Instant::now());
        bucket.try_consume(Instant::now());
    }
    assert!(
        !bucket.try_consume(Instant::now()),
        "test setup invariant: bucket should be exhausted immediately after the attack"
    );

    // Attack stops. Advance virtual time in small steps, recording the
    // first moment each mechanism admits a fresh legitimate request.
    let mut fixed_recovery: Option<Duration> = None;
    let mut bucket_recovery: Option<Duration> = None;
    for _ in 0..600 {
        advance(Duration::from_millis(100)).await;
        let elapsed = Instant::now().saturating_duration_since(start);
        if fixed_recovery.is_none() && dimension_admits(&fixed, "shared-global-bucket", 50, 60, Instant::now()) {
            fixed_recovery = Some(elapsed);
        }
        if bucket_recovery.is_none() && bucket.try_consume(Instant::now()) {
            bucket_recovery = Some(elapsed);
        }
        if fixed_recovery.is_some() && bucket_recovery.is_some() {
            break;
        }
    }

    let fixed_recovery = fixed_recovery.expect("fixed window never recovered within the test horizon");
    let bucket_recovery = bucket_recovery.expect("token bucket never recovered within the test horizon");
    println!(
        "recovery latency after attack stops - fixed window: {fixed_recovery:?}, token bucket: {bucket_recovery:?}"
    );

    assert!(
        bucket_recovery < fixed_recovery,
        "FALSIFIED: token bucket did not recover faster than the fixed \
         window (fixed={fixed_recovery:?}, bucket={bucket_recovery:?}) - \
         the qualitative 'no thundering-herd cliff' claim does not hold \
         for these parameters"
    );
}

/// RL-004: exhausting the "expensive" (FROST-ceremony-shaped) resource
/// class concurrently with ordinary "cheap" traffic - attack case is the
/// expensive-class flood, legitimate case is the concurrent cheap traffic
/// that must be unaffected.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn expensive_and_cheap_resource_classes_are_independent_under_concurrent_load() {
    let start = Instant::now();
    let expensive = Arc::new(TokenBucket::new(10.0, 0.01, start));
    let cheap = Arc::new(TokenBucket::new(100.0, 50.0, start));

    let mut handles = Vec::new();
    // Attack: flood the expensive class well past its capacity.
    for _ in 0..50 {
        let expensive = expensive.clone();
        handles.push(tokio::spawn(async move { expensive.try_consume(Instant::now()) }));
    }
    // Legitimate concurrent traffic on the unrelated cheap class.
    let mut cheap_handles = Vec::new();
    for _ in 0..50 {
        let cheap = cheap.clone();
        cheap_handles.push(tokio::spawn(async move { cheap.try_consume(Instant::now()) }));
    }

    let mut expensive_admitted = 0u32;
    for h in handles {
        if h.await.unwrap() {
            expensive_admitted += 1;
        }
    }
    let mut cheap_admitted = 0u32;
    for h in cheap_handles {
        if h.await.unwrap() {
            cheap_admitted += 1;
        }
    }

    println!("expensive-class admitted: {expensive_admitted}/50, cheap-class admitted: {cheap_admitted}/50");
    assert!(
        expensive_admitted <= 10,
        "test setup invariant: expensive class capacity should bound admission near its own limit"
    );
    assert_eq!(
        cheap_admitted, 50,
        "FALSIFIED: cheap-class admission was affected by concurrent \
         expensive-class exhaustion - the two resource classes are not \
         actually independent"
    );
}

/// RL-004, the specific new finding from the security model (§4 "MFA
/// guessing"): a per-account TOTP-attempt counter and the existing
/// per-account password-failure counter must be independent - exhausting
/// one must not affect the other, under concurrent load on both.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn totp_attempt_budget_is_independent_of_password_failure_budget() {
    let account_id = "victim";
    let counters = Arc::new(FixedWindowCounters::new(Instant::now()));

    let mut handles = Vec::new();
    for _ in 0..20 {
        let counters = counters.clone();
        handles.push(tokio::spawn(async move {
            dimension_admits(&counters, &format!("totp-fails:{account_id}"), 20, 60, Instant::now())
        }));
    }
    for _ in 0..3 {
        let counters = counters.clone();
        handles.push(tokio::spawn(async move {
            dimension_admits(&counters, &format!("password-fails:{account_id}"), 5, 60, Instant::now())
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let totp_count = counters.peek(&format!("totp-fails:{account_id}"), 60, Instant::now());
    let password_count = counters.peek(&format!("password-fails:{account_id}"), 60, Instant::now());
    assert_eq!(totp_count, 20, "FALSIFIED: TOTP counter lost updates or was contaminated");
    assert_eq!(
        password_count, 3,
        "FALSIFIED: password-failure counter was affected by concurrent TOTP-guess traffic"
    );
}

/// RL-008: the store fails *while concurrent requests are in flight*, not
/// cleanly before or after. Falsification target: does any concurrent
/// caller observe a fabricated admission decision (an `Ok` result)
/// despite the store having already gone unhealthy - i.e., is fail-closed
/// actually consistent under concurrency, not just in the single-request
/// case the existing code-reading evidence in
/// `docs/RATE_LIMITING_SECURITY_MODEL.md` §7 covers?
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn store_failure_mid_flight_never_yields_a_fabricated_admission_under_concurrency() {
    let store = Arc::new(FallibleCounters::new(Instant::now()));
    let mut handles = Vec::new();

    // 100 concurrent callers; the store is flipped unhealthy from a
    // separate task partway through, at a genuinely unpredictable point
    // relative to them (real thread scheduling, not a fixed sequence
    // point).
    for _ in 0..100u32 {
        let store = store.clone();
        // One shared bucket, deliberately - lets the assertion below
        // check that the sequence of successfully-returned counts has no
        // duplicate and no gap, proving the increment stayed strictly
        // serialized even while concurrently racing the health flip, not
        // just that requests individually landed on one side or the other.
        // Jittered so the 100 calls genuinely spread over real time
        // instead of completing as one synchronous burst before the
        // toggle task is even scheduled (confirmed necessary: an earlier
        // version of this test with no jitter saw all 100 succeed before
        // the toggle ever ran, which would have made this test
        // vacuously pass without ever exercising the race it claims to).
        let jitter = rand::rng().random_range(0..2000);
        handles.push(tokio::spawn(async move {
            sleep(Duration::from_micros(jitter)).await;
            store.try_incr_and_get("shared-bucket", 60, Instant::now())
        }));
    }
    let toggle_store = store.clone();
    let toggle = tokio::spawn(async move {
        sleep(Duration::from_micros(1000)).await;
        toggle_store.set_healthy(false);
    });

    let mut results = Vec::new();
    for h in handles {
        results.push(h.await.unwrap());
    }
    toggle.await.unwrap();

    let mut ok_counts: Vec<u64> = results.iter().filter_map(|r| r.as_ref().ok().copied()).collect();
    let err_count = results.iter().filter(|r| r.is_err()).count();
    println!(
        "store-failure-mid-flight: {}/100 succeeded before the flip, {err_count} correctly failed closed",
        ok_counts.len()
    );

    assert!(
        err_count > 0,
        "test setup invariant: the toggle should have landed mid-flight, \
         producing at least one Err"
    );
    assert!(
        !ok_counts.is_empty(),
        "test setup invariant: at least one request should have succeeded \
         before the flip"
    );

    ok_counts.sort_unstable();
    let expected: Vec<u64> = (1..=ok_counts.len() as u64).collect();
    assert_eq!(
        ok_counts, expected,
        "FALSIFIED: successful increments were not strictly serialized - \
         a duplicate or a gap in the returned counts means the health flip \
         raced the increment itself, not just the request stream around it \
         (found {ok_counts:?}, expected {expected:?})"
    );
}
