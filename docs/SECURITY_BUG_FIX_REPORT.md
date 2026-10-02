# SECURITY_BUG_FIX_REPORT

- Date (UTC): 2026-10-02
- Repository: `dodial582/broauth`
- Branch: `copilot/audit-broauth-repo`
- Scope: Repository-wide code/config audit with implemented, verifiable fixes only.
- Assumptions/limits:
  - No live production credentials/services were used.
  - Kubernetes live behavior was validated via script-level regression harnesses (no destructive cluster changes).
  - Full end-to-end drill stack (`run-verifier-drills.sh`) was not executed due required external services/secrets.

## Architecture / dependency / CI assessment (audit summary)
- Primary stack: Rust workspace (`Cargo.toml`, `crates/*`), shell operational scripts (`scripts/*`), JS/Node SDK/examples, Python drill/tests.
- Security/dependency gate verified in CI: `.github/workflows/ci.yml` `deny` job runs `cargo deny check` on `Cargo.lock`.
- CI failure evidence reviewed:
  - Workflow run `37062300733` failed in `cargo-deny` due RustSec advisory state at that time (log evidence via GitHub Actions MCP).

## Findings (confirmed, high-confidence)

### BUG-001 — Fail-open NetworkPolicy probe result in `k8s-validate.sh`
- Severity: High
- Category: Security validation integrity / false negative
- Files: `scripts/k8s-validate.sh` (previous logic around old lines 69-77; fixed at lines 77-93)
- Current (before): probe stderr was discarded and output-only check could print `OK` even if `kubectl run` failed.
- Expected: probe command failure must fail closed and never claim isolation.
- Root cause: command exit status was not checked; success/failure inferred only from grep over output.
- Impact: operators may accept signer isolation as enforced when probe never executed.
- Verification/reproduction: with mocked `kubectl` returning non-zero for `run`, old logic could miss command failure; new regression test enforces non-zero and explicit failure message.
- Status: **Fixed**.

### BUG-002 — Predictable `/tmp` file paths in `k8s-validate.sh`
- Severity: Medium
- Category: Local filesystem safety
- Files: `scripts/k8s-validate.sh` (fixed at lines 16-23, 48-62, 77-92)
- Current (before): script wrote to fixed paths such as `/tmp/broauth-render.yaml`.
- Expected: unique temporary files/dir per run.
- Root cause: hardcoded temporary output paths.
- Impact: local symlink/clobber risk and cross-run collisions.
- Verification: regression test now asserts output path uses `/tmp/broauth-k8s-validate.*` and legacy fixed file is not produced by the script run.
- Status: **Fixed**.

### BUG-003 — Broad `pkill -f` in verifier drill shutdown
- Severity: Medium
- Category: Availability / process-safety
- Files: `scripts/run-verifier-drills.sh` (fixed at lines 36-38, 63-64, 74-93)
- Current (before): `stop_rs` used `pkill -f "$EX/server.mjs"`, which can kill unrelated processes matching command line.
- Expected: kill only PIDs started by this script.
- Root cause: global process-name matching instead of PID tracking.
- Impact: accidental termination of unrelated workloads on shared hosts.
- Verification: static code inspection confirms PID-tracked shutdown path and removal of global `pkill -f`.
- Status: **Fixed**.

## Changes implemented
1. `scripts/k8s-validate.sh`
   - Added `mktemp` working dir with cleanup trap.
   - Replaced fixed `/tmp` paths with per-run files.
   - Made netpol probe fail closed:
     - explicit command-status check,
     - explicit output validation (`rc=` must exist),
     - no false `OK` on command failure.
2. `scripts/run-verifier-drills.sh`
   - Added `rs_pids` tracking and targeted stop logic.
   - Removed global `pkill -f` behavior.
3. Added regression test: `scripts/test-k8s-validate-guard.sh`.

## Test / validation commands and outcomes
- `bash -n scripts/k8s-validate.sh scripts/run-verifier-drills.sh scripts/test-k8s-validate-guard.sh` ✅
- `./scripts/test-k8s-validate-guard.sh` ✅
- `./scripts/check-k8s-manifests.sh` ✅

## Prioritization and fix rationale
1. BUG-001 (High): fix first due security false-assurance risk.
2. BUG-002 (Medium): fixed together with BUG-001 in same script path.
3. BUG-003 (Medium): fixed for operational safety with minimal behavior change.

## Deferred / observations
- No additional high-confidence, directly reproducible vulnerabilities were fixed in this change set.
- Live, environment-dependent drills remain outside this sandbox validation scope and should continue to be exercised in operator runbooks.

## Residual risks and monitoring recommendations
- Continue periodic live cluster runs of `scripts/k8s-validate.sh --netpol` on target CNI.
- Keep CI `cargo deny` gate green by updating lockfile dependencies when RustSec advisories land.
- Consider adding CI coverage for `scripts/test-k8s-validate-guard.sh` if faster script-level guardrails are desired on every push.

## Deployment / rollback notes
- Deployment impact: none (script-only hardening and test additions).
- Rollback: revert this commit if needed; no schema/data changes.
