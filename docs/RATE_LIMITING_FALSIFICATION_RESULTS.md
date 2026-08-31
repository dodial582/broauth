# Rate-Limiting Design: Falsification Results

Evidence produced by `tools/rate_limit_falsification/` (see that
directory's `README.md` for how to reproduce every number here) attempting
to falsify each invariant in `docs/RATE_LIMITING_SECURITY_MODEL.md`
revision 2 with real adversarial concurrent simulations, per this task's
own instruction that a design passes only once both the attack case and
the legitimate-user case have been demonstrated. This is design-level
evidence — an in-memory model with the same atomicity semantics the real
Postgres implementation needs, attacked with real multi-threaded tokio
tasks and, for the tightest race, exhaustive `loom` interleaving
exploration. It is not a substitute for the real integration tests
`docs/RATE_LIMITING_TEST_MATRIX.md` already requires against the actual
Rust/Postgres/HTTP stack — see "What remains undemonstrated" below.

## Methodological finding: the harness falsified itself twice, first

Worth recording before the results, because it's direct evidence the
process was adversarial rather than confirmatory:

1. **The loom positive control initially failed to find the known bug.**
   `MAX_FAILS` was left at the real production value (5) while the
   modeled attacker was only given 2 failing operations (to keep loom's
   combinatorial state space tractable) — the lock threshold was never
   reachable in the model, so `loom` correctly reported no counterexample
   for *either* policy, which would have been a false "both are safe"
   result. Diagnosed by treating the positive control's unexpected pass
   as a finding, not a formality; fixed by lowering `MAX_FAILS` to match
   the model's own operation count (`tools/rate_limit_falsification/tests/loom_lockout.rs`'s
   own doc comment on the constant records this). After the fix, the
   positive control correctly reproduces the known bug in every run.
2. **The RL-008 concurrency test initially ran vacuously.** The first
   version toggled the store's health after a single `yield_now().await`
   in a separate task; on an 8-worker-thread runtime, all 100 requester
   tasks (trivial synchronous work, no internal await) completed before
   the toggle task was even scheduled — 100/100 succeeded, 0 failed, and
   the test's own setup-invariant assertion caught this rather than
   silently reporting a pass. Fixed by adding randomized jitter to both
   the requesters and the toggle so the flip genuinely lands mid-flight;
   confirmed stable across 5 repeated runs with real variance each time
   (11–42 requests succeeding before the flip, the rest correctly
   rejected).

## Per-invariant results

| Invariant | Attack case | Legitimate-user case | Verdict |
|---|---|---|---|
| **RL-001** (actor fairness) | `hierarchical_ip_counters_are_not_cross_contaminated_under_a_botnet`: 300-source botnet, real multi-threaded writes to ~320 distinct concurrent keys | Same test: 20 distinct legitimate actors' own counters read back exactly matching what each one individually sent — zero cross-contamination | **Corroborated** for the disjointness claim under real concurrency. Does not and cannot claim IP alone is sufficient (§3 of the security model already disproves that) |
| **RL-001/credential stuffing** | `account_dimension_catches_distributed_credential_stuffing_ip_dimension_cannot`: 200 distinct-IP attackers, 1 attempt each, none individually caught by any per-IP counter | Same test: the account-level counter correctly aggregated all 200 concurrent writes (`fails() == 200` exactly, no lost updates) and locked — proving the account dimension catches what IP structurally cannot | **Corroborated** |
| **RL-002** (service protection) | `token_bucket_recovers_far_faster_than_a_fixed_window_after_an_attack_stops`: both mechanisms saturated by the same attack load | Same test: first legitimate request after the attack stops — fixed window: **60s**; token bucket: **1.2s** | **Corroborated** qualitatively (no discrete-window cliff). The *cost-to-trigger* half of RL-002 is not re-quantified here — the token bucket's actual capacity/refill numbers remain an open, undecided question (`docs/RATE_LIMITING_DECISIONS.md` §7 item 3), so a "harder to trigger than 250 requests" claim would be fabricated, not evidenced, until those numbers are set |
| **RL-003** (account lockout DoS), exhaustive | `loom_lockout.rs::proof_priority_never_rejects_the_owners_valid_attempt` — **every interleaving loom explored**, the owner's valid attempt succeeded | `loom_lockout.rs::strict_lockout_positive_control_loom_finds_the_known_bug` — confirms the harness *can* find the real bug (it does, reliably), making the above a meaningful negative result, not an artifact of a harness that can't detect failure | **Corroborated exhaustively** within the modeled bound |
| **RL-003**, Monte Carlo (real OS threads) | `owner_succeeds_under_concurrent_attack_across_many_randomized_trials`: 500 trials, real thread scheduling, randomized jitter | Same 500 trials, matched pair: **ProofPriority: 0/500 owner rejections. StrictLockout: 52/500 and 43/500 across separate runs** (positive control, consistently nonzero) | **Corroborated**, complementary evidence to the exhaustive loom result using genuine multi-core races |
| **RL-003**, recovery ordering | `loom_lockout.rs::recovery_secret_verified_before_lock_check_never_rejects_the_true_secret` — exhaustive, same structure as login | Same test | **Corroborated exhaustively** |
| **RL-004** (independent budgets), FROST-ceremony class | `expensive_and_cheap_resource_classes_are_independent_under_concurrent_load`: expensive class flooded well past its 10-token capacity (50 concurrent attempts) | Same test: cheap class, concurrently loaded, **50/50 admitted**, completely unaffected | **Corroborated** |
| **RL-004**, MFA vs. password budgets | `totp_attempt_budget_is_independent_of_password_failure_budget`: 20 concurrent TOTP-guess writes | Same test: 3 concurrent password-failure writes, final counts exactly 20 and 3 respectively — no cross-contamination | **Corroborated** |
| **RL-005** (recovery brute-force difficulty) | Not modeled as a concurrency scenario — this is an entropy/probability claim (2^-256-scale), not a race condition. Concurrency has no bearing on whether a 256-bit secret is guessable | N/A | **Out of scope for this harness by design**, not skipped — already proven via the entropy argument in `docs/RATE_LIMITING_SECURITY_MODEL.md` §4/§6, unchanged and unweakened by this pass |
| **RL-006** (proxy spoofing) | Not modeled — this is a header-parsing correctness property (`resolve_client_ip`'s logic), not a concurrency question | N/A | **Out of scope for this harness**, already proven by 4 existing unit tests, unaffected by this revision |
| **RL-007** (concurrency correctness) | `loom_lockout.rs::concurrent_failures_never_lose_an_update_or_double_apply` (exhaustive) + the botnet cross-contamination test above | Same tests | **Corroborated**, both exhaustively (loom) and empirically (real threads, adversarial_sim.rs) |
| **RL-008** (limiter-store failure) | `store_failure_mid_flight_never_yields_a_fabricated_admission_under_concurrency`: 100 concurrent requests, store health flipped mid-flight at a genuinely unpredictable point across 5 repeated runs | Same test: every successful request's returned count formed an exact, gap-free, duplicate-free sequence (`1..=ok_count`) even while racing the flip — no torn or fabricated admission observed | **Corroborated**, newly added this pass (not covered by the prior revision, which only had code-reading evidence for the single-request case) |

## Concrete numbers, for reference

- NAT/shared-IP false-positive rate: 10 legitimate users behind one IP,
  limit 5/window → **5 wrongly rejected**, matching the arithmetic
  prediction exactly (`LEGIT_USERS - PER_IP_LIMIT`). Quantifies the
  already-disclosed trade-off; not a pass/fail criterion.
- Recovery latency after an attack stops: fixed window **60s** vs. token
  bucket **1.2s**, for the specific capacity/rate pair used in the test
  (50 capacity, 50/60 refill-per-second) — illustrative of the mechanism's
  shape, not a claim about the eventual production numbers.
- RL-003 Monte Carlo: **0/500** owner rejections under ProofPriority
  across repeated runs; StrictLockout's positive control consistently
  nonzero (43–52/500 observed across runs, expected to vary run to run
  since it depends on real thread-scheduling jitter, not a fixed count).
- RL-008: 11–42 of 100 concurrent requests succeeded before the health
  flip landed, varying by run (confirms the flip's timing is genuinely
  nondeterministic relative to the request stream, not fixed) — 0
  torn/duplicate/fabricated results in any run.

## What remains undemonstrated

Unchanged from `docs/RATE_LIMITING_TEST_MATRIX.md`'s own scope statement,
restated here so this document isn't mistaken for closing the blocker:

- No real HTTP request has been sent to the real `axum::Router` under any
  of these scenarios — this is a model of the design, not the
  implementation.
- No real Postgres database was involved — the model's atomicity is
  *designed to match* what a single SQL statement guarantees (see
  `FallibleCounters`'s doc comment for the specific case this mattered),
  but that match has not itself been verified against real `sqlx`/Postgres
  behavior.
- No real OPAQUE client flow was exercised — `valid`/`Invalid` proof
  results are modeled as booleans supplied directly by the test, not
  produced by running `broauth-opaque` end-to-end.
- No multi-instance/multi-process test exists yet — every simulation here
  runs inside one process (multiple OS threads, not multiple
  `broauth-server` instances against shared state).
- The service-protection layer's actual capacity/refill numbers remain
  unset (`docs/RATE_LIMITING_DECISIONS.md` §7 item 3) — the token-bucket
  results above demonstrate the *mechanism's* shape advantage, not a
  verified production threshold.

## Conclusion

Every invariant in scope for concurrent falsification (RL-001, RL-002,
RL-003, RL-004, RL-007, RL-008) was attacked with a real adversarial case
and demonstrated with a matched legitimate-user case, per this task's own
requirement — none were left as an assertion without an attempted
counterexample. Two invariants (RL-005, RL-006) are correctly out of
scope for a concurrency harness and remain evidenced by the arguments
already in the security model document. The design in
`docs/RATE_LIMITING_DECISIONS.md` revision 2 survived every falsification
attempt made against it at the model level; `docs/RATE_LIMITING_TEST_MATRIX.md`'s
real-implementation tests are the next, still-required step before the
blocker can be called fixed.
