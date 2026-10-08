# Current Status — Phase 0

> **Historical snapshot.** The repository and deployment claims below describe
> an earlier Phase 0 state and must not be used as the live 2026-09-24
> baseline. See `docs/LIVE_ENGINEERING_STATUS_2026-09-24.md` for the current
> source findings, executed gates, and unresolved production blockers.

Produced by `/engineering:deploy-checklist` Phase 0. Evidence tags: **FACT**
(directly verified this session, commands/output below), **EXTERNAL** (cited
source, fetched), **INFERENCE** (reasoned, labelled), **UNKNOWN** (not
proven). This file is the baseline Phase 1 (release triage) and every later
phase reads before starting, per the command's own pre-phase rule — keep it
current, don't let it go stale the way `docs/PRODUCTION_READINESS.md` once
did.

## Repository / git state

FACT (`git log --oneline -5`, `git status --short`, run this session):

```
7438636 fix: per-IP rate limiting with trusted-proxy XFF handling
6e8ab95 chore: untrack server.log, add *.log to gitignore
f2f2dde BroAuth v0.1 — OPAQUE+FROST+DPoP auth system
```

Working tree is **not clean**:
- Modified, uncommitted: `crates/broauth-frost/tests/correctness.rs`,
  `crates/broauth-server/src/age_identity.rs`,
  `crates/broauth-token/tests/attack_regressions.rs` — these are the
  remaining `docs/INTERNAL_AUDIT.md` Track 3/4 changes (FROST single-signer
  test, age-identity parse tests, kid-confusion regression test)
  deliberately left out of the `7438636` commit as out-of-scope at the time.
- Untracked: `docs/INTERNAL_AUDIT.md`, `docs/PRODUCTION_READINESS.md`,
  `docs/READINESS_TRIAGE.md`, `.claude/` (this command and its directory).
- Remote: `https://github.com/dodialfayed583-source/broauth.git` *(old repository, private, not publicly reachable; the project moved to `reasonable582-collab/broauth` on 2026-09-22, DESIGN_DELTA #171/#173)* (moved 2026-09-14 from `dodialfayed582-star/broauth`, whose Actions were blocked by billing), `main` up to
  date with `origin/main` as of `7438636`.

**Action needed before this program can treat "committed" as meaningful**:
decide whether to commit the three modified files and the three untracked
audit docs, or leave them working-tree-only. Not decided by this phase —
flagged for the user, per this program's own stop-condition rules (this
isn't a security-model decision, but committing audit docs and test files
is still a repo-history choice belonging to the user, not an unattended
phase).

## Test / lint / supply-chain state

FACT, all run live this session against current working-tree state
(includes the three uncommitted files above):

- `cargo test --workspace`: **124 passed, 0 failed, 6 ignored**.
- `cargo clippy --workspace --all-targets -- -D warnings`: clean, 0
  warnings.
- `cargo fmt --check`: clean.
- `cargo deny check`: `advisories ok, bans ok, licenses ok, sources ok`
  (the one pre-existing justified `chacha20` yank warning still present,
  unrelated to any change this session — see `docs/PRODUCTION_READINESS.md`
  §3 for the full account, not re-derived here).

## Docs inventory

FACT (`ls -la docs/*.md`, mtimes this session). 21 files. Three groups:

**Design/spec (early, Aug 24, largely unchanged since)**: `API_DESIGN.md`,
`ARCHITECTURE_DECISION.md`, `DATABASE_SCHEMA.md`, `DESIGN_SUMMARY.md`,
`PROTOCOL_SPEC.md`, `SYSTEM_ARCHITECTURE.md`, `SECURITY_REVIEW_CHECKLIST.md`.
`docs/READINESS_TRIAGE.md` (Aug 30, area V) already flagged
`SYSTEM_ARCHITECTURE.md`/`SECURITY_REVIEW_CHECKLIST.md` specifically as
describing a materially earlier design with no historical marker — not
re-verified further this phase, carried forward as a known gap.

**Operational (Aug 25–27)**: `THREAT_MODEL.md`, `NEXT_PHASE_PLAN.md`,
`COORDINATOR_AUTHORIZATION_REVIEW.md`, `IMPL_STATUS.md`, `AUDIT_NOTES.md`,
`RUNBOOK.md`, `OPERATIONS.md`, `AUDIT_SUMMARY.md`, `AUDIT_BRIEF.md`,
`AUDIT_COMMISSION.md`, `DEPLOYMENT.md`, `INTERNAL_AUDIT.md` (Aug 27, 5-track
internal adversarial audit — 1 real robustness fix, NUL-byte handling in
`claims_as_map`, no privilege-escalation/alg-confusion/DPoP-bypass
survived; `RELEASE GATE: NOT READY — external audit still required`).

**Latest readiness program (Aug 30)**: `DESIGN_DELTA.md` (running changelog,
last entry 111 = the rate-limit fix), `READINESS_TRIAGE.md` (Phase 1, 23
areas, 0 BROKEN), `PRODUCTION_READINESS.md` (Phase 2 — measured Q/O/P,
live-browser pass, red-teamed T, found+fixed the cross-user rate-limit DoS;
corrected in place this same program after a machine-restart recovery pass
found its own header/conclusion contradicted its gates table — see that
file's own correction notes for the full account).

**This program's own status**: `docs/CURRENT_STATUS.md` (this file).
`docs/RELEASE_TRIAGE.md`, `SECURITY_REVIEW.md`, `SECURITY_INVARIANTS.md`,
`PROTOCOL_CONFORMANCE.md`, `INTEROPERABILITY.md`, `BROWSER_E2E.md`,
`DEPLOYMENT_VERIFICATION.md`, `FAILURE_RECOVERY_VERIFICATION.md`,
`PERFORMANCE_REPORT.md`, `SUPPLY_CHAIN.md`, `OPERATIONS_VERIFICATION.md`,
`FINAL_ADVERSARIAL_REVIEW.md`, `SECURITY_RELEASE_MATRIX.md`,
`FINAL_SECURITY_REVIEW.md` do not exist yet — Phases 1–13 not started.

## CI coverage

FACT (`.github/workflows/ci.yml`, read this session). Five jobs:
- `test`: checkout → `cargo fmt --check` → `cargo clippy -D warnings` →
  `cargo test --workspace`. Runs on every push/PR — this is what actually
  gates merges day to day.
- `ignored-integration-tests`: the `--ignored` suites needing real
  processes/DB (`byzantine_signer_tests`, `mid_ceremony_failure_tests`,
  `e2e_real_processes`), plus a **separate live-Docker job**:
  `docker compose up --wait --build` → `dpop_negative_matrix_live_docker` →
  `full_oidc_e2e_live_docker` → `docker compose down -v`.
- `deny`: `cargo deny check`.
- `fuzz`: `cargo-fuzz`, targets not enumerated this pass.
- `wasm`: `cargo clippy` for `broauth-web`/`broauth-token` on
  `wasm32-unknown-unknown`, `wasm-pack test --headless --chrome`.

**Gaps, FACT from reading the file**: no `cargo audit` step (only `cargo
deny`), no SBOM generation step, no step exercising the two new adversarial
test files' specific scenario coverage beyond what `cargo test --workspace`
already picks them up for automatically (they're plain integration tests,
not gated behind `--ignored`), no real-browser (Claude-in-Chrome-style) E2E
step — only `wasm-pack`'s narrower WASM-API-surface coverage, a gap
`docs/INTERNAL_AUDIT.md` Track 3 already named explicitly. No step re-runs
the `docker compose down -v && up` restart-gotcha scenario or asserts it's
fixed. **Fixed 2026-08-31, after this Phase 0 snapshot was written** —
see `docs/DESIGN_DELTA.md` item 115 and `docs/DEPLOYMENT_VERIFICATION.md`'s
corrected Restart idempotency section; CI still has no step re-running this
specific check, which is now a coverage gap for a fixed behavior rather
than for a known-broken one.

## Live deployment state (this session)

FACT (`docker ps -a`, `docker-compose.yml` read, this session): the full
stack is **currently up and healthy** from the prior session's Task 3
verification — `broauth-server`, `postgres`, `signer1/2/3` all
`Up ... (healthy)`, `dkg-setup` `Exited (0)` (correct — one-shot ceremony,
not meant to stay running). This was a genuinely clean `docker compose down
-v && up --wait --build` at the time, not a stale/reused container.

`docker-compose.yml` (161 lines, `broauth-server` service): no
`TRUSTED_PROXY_IPS` env var set. **This is correct, not a gap**, for this
specific compose file — nothing fronts `broauth-server` with a reverse
proxy here (client hits `:8080` directly), so `resolve_client_ip` correctly
never trusts `X-Forwarded-For` in this topology. It does mean area S
(reverse-proxy example / real deployment behind TLS termination) is
**still genuinely untested**, not merely undocumented — carried forward
from `docs/PRODUCTION_READINESS.md`.

Two dev-convenience secrets are plaintext in `docker-compose.yml`:
`SIGNER_BEARER_TOKEN` and per-service `BROAUTH_AGE_IDENTITY` values. Not
independently evaluated this phase as a finding — noting for Phase 2/8 to
pick up (whether this is an accepted local-dev-only convention already
documented elsewhere, or a real gap).

## Migrations

FACT (`ls crates/broauth-server/migrations/`): 19 migrations, `0001` through
`0019` (users, device keys, credentials, sessions, revocation events, audit
log, OAuth clients + redirect URIs, authorization codes, browser sessions,
recovery secrets, TOTP secrets + confirmation, admin credential
revocations, DPoP jti replay + its seen-at index, rate-limit counters). Not
independently re-verified for rolling-upgrade safety this phase — that's
Phase 5/6's job.

## Dependencies

FACT (`Cargo.toml` workspace block, read this session): 8 workspace
members (`broauth-cli`, `broauth-frost`, `broauth-opaque`, `broauth-server`,
`broauth-signer`, `broauth-signing-input`, `broauth-token`, `broauth-web`).
`ed25519-dalek 3.0.0` pinned at the workspace level with an inline comment
explaining why (keeps `broauth-token`'s verifier and `broauth-cli`'s
device-keypair derivation on the exact same type, confirmed dormant/
non-colliding with `opaque-ke`'s own optional `ed25519-dalek 2.2.0` via
`cargo tree -i`). Full dependency tree / advisory detail is Phase 8's job,
not re-derived here beyond the `cargo deny`/`cargo audit` results already
cited above from `docs/PRODUCTION_READINESS.md` §3 (chacha20 yank, 23
duplicate-version warnings, both pre-existing and unrelated to any change
this session).

## Crypto / authn / authz / OIDC / DPoP / FROST / browser-WASM

**Not re-derived from scratch this phase** — `docs/READINESS_TRIAGE.md`,
`docs/PRODUCTION_READINESS.md`, and `docs/INTERNAL_AUDIT.md` already carry
extensive, live-verified, evidence-tagged coverage of every one of these
areas as of Aug 30 (protocol correctness, OIDC/OAuth flow, DPoP negative
matrix, FROST byzantine/failure tests, claim-provenance/admin-privilege
fix, browser E2E via real Chrome, WASM headless-Chrome CI coverage). Phase
0's job is inventory, not re-verification — **Phase 1 (release triage) is
where each of these gets re-checked against current disk state and
reclassified**, not assumed PASS from this file. Treat every PASS claim in
the cited docs as a hypothesis for Phase 1 to confirm or correct, per this
program's own pre-phase rule.

## Reconciliation against existing history

No contradictions found this phase between `DESIGN_DELTA.md`,
`READINESS_TRIAGE.md`, `PRODUCTION_READINESS.md` (post-correction), and
live disk/runtime state. The one thing worth flagging forward: `INTERNAL_AUDIT.md`'s
own closing line is `RELEASE GATE: NOT READY — external audit still
required` (Aug 27) and `PRODUCTION_READINESS.md`'s corrected closing line
is `DECISION: GO, pending only W (external audit)` (Aug 30, post-fix). These
are **not actually in conflict** — both agree the external audit (W) is the
standing open gate — but they use different top-line language ("NOT READY"
vs. "GO pending W") for what is, on inspection, the same underlying claim.
Phase 13 should pick one canonical phrasing rather than let two documents
say it two different ways.

## Open items carried into Phase 1

1. Uncommitted files (three modified, three untracked docs, `.claude/`) —
   user decision needed on whether/when to commit.
2. No `cargo audit` or SBOM step in CI (Phase 8).
3. No real-browser E2E step in CI, only `wasm-pack test` (Phase 4).
4. Docker restart gotcha (`docker compose up` alone can't restart an
   already-provisioned stack) still unfixed (Phase 5).
5. Stale Dockerfile healthcheck (`nc -z` instead of real `/health`) still
   unfixed (Phase 5).
6. No reverse-proxy example/test (Phase 5/13's area S).
7. `chacha20` yank not updated, 23 duplicate dependency versions not
   individually decided on (Phase 8).
8. Two-tier doc staleness (`SYSTEM_ARCHITECTURE.md`,
   `SECURITY_REVIEW_CHECKLIST.md`) not marked historical (Phase 13).
9. `INTERNAL_AUDIT.md` vs. `PRODUCTION_READINESS.md` closing-line phrasing
   (above) — reconcile in Phase 13.
