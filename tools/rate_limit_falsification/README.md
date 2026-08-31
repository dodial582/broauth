# Rate-limit design falsification harness

Not production code, not a workspace member (its own `[workspace]`
table, see `Cargo.toml`'s comment). An in-memory model of the design
proposed in `../../docs/RATE_LIMITING_SECURITY_MODEL.md` and
`../../docs/RATE_LIMITING_DECISIONS.md`, built to attack that design with
real adversarial concurrent simulations before any of it is implemented
against the real Postgres/axum stack. Results are recorded in
`../../docs/RATE_LIMITING_FALSIFICATION_RESULTS.md` - this directory is
the reproducible evidence behind that document, not a replacement for it.

## Run everything

```sh
cd tools/rate_limit_falsification
cargo test                                              # Monte Carlo simulations (real multi-threaded concurrency)
RUSTFLAGS="--cfg loom" cargo test --release --test loom_lockout   # exhaustive interleaving exploration (release mode matters - loom is CPU-heavy)
```

## What's here

- `src/lib.rs` — the model: hierarchical fixed-window counters
  (`FixedWindowCounters`), the service-protection token bucket
  (`TokenBucket`), the account lockout state machine with both compared
  policies (`AccountLockout`, `LockPolicy`), and a failure-injectable
  counter store (`FallibleCounters`) for the RL-008 scenario. Every
  primitive mirrors the real design's *semantics* (atomic
  increment-and-check, one lock per critical section, no TOCTOU windows
  the real single-round-trip database calls wouldn't have) — see each
  type's doc comment for exactly which real code it stands in for.
- `tests/adversarial_sim.rs` — Monte Carlo simulations using real tokio
  tasks (genuine multi-threaded OS scheduling, not a deterministic model)
  across many randomized trials, plus `tokio::time` pause/advance for the
  time-extended service-protection scenarios. Each test's doc comment
  states which invariant it attempts to falsify and names both the attack
  case and the legitimate-user coexistence case.
- `tests/loom_lockout.rs` — exhaustive bounded interleaving exploration
  of the lockout state machine specifically (the tightest, most
  safety-critical race), using `loom`. Includes a required positive
  control: a test that the harness *can* reproduce today's real,
  already-proven-live bug (strict lockout blocking a valid proof) —
  without that, a "passing" result for the new policy wouldn't be
  trustworthy evidence of anything.

## What this does and does not prove

Does: falsify or corroborate the *design's* claimed invariants under
concurrency, using the same synchronization semantics the real
implementation would need. A race found here is a real design flaw, not
a storage-implementation artifact — the atomicity boundaries are chosen
to match what a single Postgres statement actually guarantees, not to be
convenient for the model (see `FallibleCounters`'s doc comment for a
specific instance: a naive two-lock model would have produced a false
positive that doesn't exist in the real single-round-trip design).

Does not: replace the real integration tests required by
`../../docs/RATE_LIMITING_TEST_MATRIX.md` (real HTTP requests against the
real `axum::Router`, a real Postgres database, real OPAQUE client flows,
a genuine multi-process/multi-instance test). This harness validates the
design before paying the cost of implementing it; it is not evidence
about the eventual Rust/SQL implementation's own correctness, which still
needs its own tests once written.
