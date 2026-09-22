# CI falsification plan — run only once Actions billing is restored

~~**Status: not yet executed — but now executable.**~~ **Status: EXECUTED 2026-09-21 — all nine injections failed in CI as predicted** (runs `35648001772`, `35648007859`, `35648013255`, `35648018189`, `35648049561`, `35648022111`, `35648027401`, `35648032144`, `35648037336`, against the green baseline `35645360686`; DESIGN_DELTA #174). Every predicted job, step and message matched what CI printed (the plan's `<line>` placeholders resolved to `docs/RUNBOOK.md:251` and `docs/OPERATIONS.md:146`). One thing was not predicted: guard 3's run also failed `cargo test`, on an unrelated wall-clock flake. *(Earlier status, kept:)* Actions runs again on the new
repository, `reasonable582-collab/broauth`: run `35641574726` (advisory scan,
2026-09-21T18:55Z UTC) executed 7 of 8 steps and succeeded (DESIGN_DELTA #173).
Next: a baseline CI run on `main`, then the branches below. *(History:)* GitHub Actions stopped executing work on
2026-09-16: the last run to execute any step was `34997496291` (`26884e0`,
2026-09-15T16:50Z); the first that did not was `35050267620` (`b1c87e3`,
2026-09-16T03:02Z); every run since has executed **0 steps**. A blocked run
proves nothing, so **no branch below should be pushed until billing is back.**
See [`AUDIT_PACKAGE.md`](AUDIT_PACKAGE.md) for which guards have and have not
been observed failing, with run IDs.

## Before starting

1. **Confirm billing is restored.** Push any trivial change to `main` (or re-run
   the latest CI run) and check it executes **more than 0 steps**:
   `gh run view <id> --json jobs -q '[.jobs[].steps|length]|add'`.
2. **One regression per branch.** The policy-sandbox, verifier and
   compose-restart guards are all steps of the same `fmt, clippy, test` job, and
   a job stops at its first failing step — so two injections on one branch would
   let the earlier one mask the later. Each branch below carries exactly one.
3. **Trigger.** CI runs on pushes to `main` and on pull requests *to* `main`
   (`.github/workflows/ci.yml`), so each regression is exercised by opening a PR
   from its scratch branch. The advisory workflow is the exception (see 5).
4. **Record, then restore.** For each: note the run ID, the failing job and
   step, and the exact log line; close the PR unmerged; delete the branch; then
   update the "Failed in CI" column of the table in `AUDIT_PACKAGE.md`.

Never inject a real secret. Item 4 uses a synthetic string that matches the
pattern but is not a valid key.

## The ~~six~~ ~~seven~~ ~~eight~~ nine guards

The brief named five; a sixth CI guard (`check-compose-restart.sh`) was found
during the 2026-09-21 reconciliation and is included. A seventh
(`check-ignore-reasons.sh`) was added in the same reconciliation, after RC1,
and an eighth (`check-references.sh`) in the pass after it.

### 1. Policy sandbox — `scripts/check-policy-sandbox.sh`

| | |
|---|---|
| **Inject** | In `crates/broauth-policy-host/tests/sandbox_tests.rs`, add `#[ignore]` on the line above `fn authenticated_context_is_allowed_by_the_real_guest_policy()` (currently line 45). |
| **Branch** | `ci-falsify-policy-sandbox` → PR to `main` |
| **Expected failure** | job `fmt, clippy, test` · step `policy sandbox falsification suite ran, and none were skipped` |
| **Expected message** | `FAIL: 1 sandbox test(s) are #[ignore]d. These must always run.` and `FAIL: only 10 sandbox tests passed, expected at least 11.` |
| **Also red (expected)** | The injection is a *bare* `#[ignore]`, so job `every #[ignore] carries a reason` (guard 7) also fails on this branch, naming `crates/broauth-policy-host/tests/sandbox_tests.rs:45`. It is a separate job, so it cannot mask the policy-sandbox step; record both. To exercise guard 1 alone, inject `#[ignore = "falsify"]` instead — the sandbox guard reports the same two lines. |
| **Restore** | `git checkout main -- crates/broauth-policy-host/tests/sandbox_tests.rs`; close PR; delete branch |
| **Locally falsified** | `effd657` |

### 2. DPoP verifier suites — `scripts/check-verifier-tests.sh`

| | |
|---|---|
| **Inject** | In `examples/protected-api/test/verifier.test.mjs`, change `test("accepts a valid proof and returns the bound subject"` (currently line 50) to `test.skip(...)`. |
| **Branch** | `ci-falsify-verifier` → PR to `main` |
| **Expected failure** | job `fmt, clippy, test` · step `verifier regression suites ran, and none were skipped` |
| **Expected message** | `FAIL: 1 Node test(s) were skipped. These must always run.` (17 still pass, above the minimum of 16, so the count check does not also fire.) |
| **Note** | This step runs after `cargo test`, so it fails well into the job, not at the start. |
| **Restore** | `git checkout main -- examples/protected-api/test/verifier.test.mjs`; close PR; delete branch |
| **Locally falsified** | `ce9fb47` |

### 3. K8s manifest assertions — `scripts/check-k8s-manifests.sh`

| | |
|---|---|
| **Inject** | In `deploy/kubernetes/base/dkg-job.yaml`, change the `wait-for-signers` command's `- /bin/bash` to `- /bin/sh`. |
| **Branch** | `ci-falsify-k8s-manifests` → PR to `main` |
| **Expected failure** | job `k8s manifest static assertions (cluster-free)` · step `static assertions ran, and none were skipped` |
| **Expected message** | `FAIL: DKG wait-for-signers uses /dev/tcp under '/bin/sh', not /bin/bash.` |
| **Restore** | `git checkout main -- deploy/kubernetes/base/dkg-job.yaml`; close PR; delete branch |
| **Locally falsified** | `b1c87e3` |

### 4. Committed-secret scan — `scripts/check-no-secrets.sh`

| | |
|---|---|
| **Inject** | `printf 'AGE-SECRET-KEY-1%s\n' TESTTESTTESTTESTTESTTEST >> docs/RUNBOOK.md` — a synthetic string that matches the pattern but is **not** a valid key. *(Corrected 2026-09-22: this cell used to spell the synthetic key out in full, so this plan itself tripped the secret guard from `23dfaa2` onward; it is now assembled at injection time.)* |
| **Branch** | `ci-falsify-secret-scan` → PR to `main` |
| **Expected failure** | job `committed-secret scan (allowlist-based)` · step `secret patterns checked, each controlled, none skipped` |
| **Expected message** | `FAIL[age-key]: secret-shaped content outside the allowlist:` followed by `docs/RUNBOOK.md:<line>:` and the injected string |
| **Restore** | `git checkout main -- docs/RUNBOOK.md`; close PR; delete branch |
| **Locally falsified** | `017ad64` |

### 5. Scheduled advisory scan — `.github/workflows/advisories.yml`

| | |
|---|---|
| **Inject** | In `deny.toml`, remove the `RUSTSEC-2023-0089` entry from `[advisories] ignore`, leaving `ignore = []`. |
| **Branch** | `ci-falsify-advisories` — **push the branch, do not open a PR.** Scheduled runs only ever use the default branch, so trigger it with `gh workflow run advisories.yml --ref ci-falsify-advisories`. (A PR would also turn the push-gate `deny` job red, which would confound the result.) |
| **Expected failure** | job `cargo-deny advisories (scheduled, main)` · step `cargo deny check advisories` |
| **Expected message** | `error[unmaintained]: atomic-polyfill is unmaintained`, `ID: RUSTSEC-2023-0089`, then `advisories FAILED` |
| **Also expected** | step `open or update a tracked issue on failure` runs and opens an issue titled `Scheduled advisory scan failed on main` (the title says `main` even on a dispatched branch; the body names the real ref). **Confirm the email notification arrives** — this is the only guard whose purpose is to alert a human. |
| **Restore** | `git checkout main -- deny.toml`; delete the branch; close the test issue |
| **Locally falsified** | `a226a8a` |

### 6. Compose restart policy — `scripts/check-compose-restart.sh`

| | |
|---|---|
| **Inject** | In `docker-compose.yml`, delete the `restart: unless-stopped` line from the `signer2` service. |
| **Branch** | `ci-falsify-compose-restart` → PR to `main` |
| **Expected failure** | job `fmt, clippy, test` · step `every long-running compose service restarts after a crash` |
| **Expected message** | `FAIL -f docker-compose.yml: no restart policy on signer2 (restart: None)` — and, because the HA overlay inherits `signer2`, a second line: `FAIL -f docker-compose.yml -f docker-compose.pg-ha.yml: no restart policy on signer2 (restart: None)` |
| **Note** | This is a configuration check, not a run-shape guard: it has no positive control or minimum count, so it cannot detect that it was skipped. |
| **Restore** | `git checkout main -- docker-compose.yml`; close PR; delete branch |
| **Locally falsified** | `a6b5134` (DESIGN_DELTA #159); both expected lines above re-observed locally on 2026-09-21 by the same injection |

### 7. Ignore reasons — `scripts/check-ignore-reasons.sh`

| | |
|---|---|
| **Inject** | In `crates/broauth-server/tests/proxy_tls_live_docker.rs`, replace the attribute above `fn repro_login_page_omits_authorization_header_on_complete()` (currently line 512) with a bare `#[ignore]`. |
| **Branch** | `ci-falsify-ignore-reasons` → PR to `main` |
| **Expected failure** | job `every #[ignore] carries a reason` · step `no bare #[ignore], controlled, count-checked` |
| **Expected message** | `FAIL: #[ignore] without a reason - write #[ignore = "what it needs"]:` followed by `crates/broauth-server/tests/proxy_tls_live_docker.rs:512:#[ignore]` |
| **Note** | Run-shape guard: an inline positive control, plus a non-vacuous scan (at least one `.rs` file walked and one ignore attribute found). ~~a minimum of 35 ignore attributes (the RC1 count, run `34915004022`)~~ — the fixed floor was removed (DESIGN_DELTA #171) because un-ignoring a test is an improvement and turned it red. |
| **Restore** | `git checkout main -- crates/broauth-server/tests/proxy_tls_live_docker.rs`; close PR; delete branch |
| **Locally falsified** | 2026-09-21, in the commit that introduced it (DESIGN_DELTA #170): the injection above exits 1 with exactly the message above; an empty reason (`#[ignore = "  "]`) exits 1 the same way; a classifier that accepts everything fails the positive control; a scan pointed at no files fails with `FAIL: found 0 #[ignore] attributes, expected at least 35.` Each restored and re-run green. **Re-falsified after the floor was removed (DESIGN_DELTA #171):** the bare-ignore injection still exits 1 with the message above; a scan pointed at no files now fails with `FAIL: vacuous scan - 0 .rs files walked, 0 #[ignore] attributes found.`; the accept-everything classifier still fails the control; and deleting one `#[ignore]` (34 remain) now stays green, where the floor made it red. **Never in CI** — introduced after the billing block. |

### 8. Cited references exist — `scripts/check-references.sh`

| | |
|---|---|
| **Inject** | Append to `docs/OPERATIONS.md` the line ``Fixed in commit `8badf00d1`.`` (a hash that does not exist). |
| **Branch** | `ci-falsify-references` → PR to `main` |
| **Expected failure** | job `cited commits and runs exist` · step `every cited commit resolves; every cited run is recorded, 0-step runs cited as such` |
| **Expected message** | `FAIL: 8badf00d1 is exempt only in docs/CI_FALSIFICATION_PLAN.md but is cited at docs/OPERATIONS.md:<last line>` (this plan quotes the fake hash, so the allowlist exempts it in this file only; any other fake hash gives `FAIL: commit <hash> does not exist in this repository - cited at …`) |
| **Second injection (separate branch, `ci-falsify-references-0step`)** | Append ``The k8s guard passed in CI run `35050386642`.`` — a real run that executed 0 steps. Expected: `FAIL: run 35050386642 executed 0 steps but is cited as evidence at docs/OPERATIONS.md:<last line> without saying so` |
| **Note** | Needs `fetch-depth: 0`; the job sets it. Run IDs are checked against `docs/evidence/actions-runs.tsv`, not the live API — the runs live in a repository the CI token cannot read. `--live` re-verifies the snapshot and is run by hand. |
| **Restore** | `git checkout main -- docs/OPERATIONS.md`; close PR; delete branch |
| **Locally falsified** | 2026-09-21 (DESIGN_DELTA #171): the fabricated hash, the 0-step citation, a run ID absent from the snapshot, an allowlist entry cited nowhere, and a shallow clone each exit 1 with a specific message; restored and green. `--live` re-verified all 25 snapshot rows against the GitHub API. **Never in CI.** |

### 9. One pinned toolchain, digest-pinned bases — `scripts/check-toolchain.sh`

| | |
|---|---|
| **Inject** | In `.github/workflows/ci.yml`, change the `test` job's toolchain step back to `uses: dtolnay/rust-toolchain@stable` and delete its `toolchain: "1.98.1"` line. |
| **Branch** | `ci-falsify-toolchain` → PR to `main` |
| **Expected failure** | job `one pinned toolchain, digest-pinned base images` · step `toolchain and base-image pins agree` |
| **Expected message** | `FAIL: .github/workflows/ci.yml:59 (job test): toolchain 'stable', rust-toolchain.toml says '1.98.1'` |
| **Restore** | `git checkout main -- .github/workflows/ci.yml`; close PR; delete branch |
| **Locally falsified** | 2026-09-22 (DESIGN_DELTA #175): floating `@stable`, an unpinned `debian:bookworm-slim`, a `rust-toolchain.toml` that disagrees with every builder (12 failures), and `@nightly` outside the fuzz job each exit 1. **Never in CI.** |

**Guard 8, extended 2026-09-22 (DESIGN_DELTA #175):** besides existence, every cited commit and every cited run's head commit must now be reachable from an approved remote ref (`main`, `archive/*`, tags), read with `git ls-remote origin` at check time; it fails closed if the remote cannot be read. Falsified locally: a commit that exists only in the local clone, the same commit behind a fake local remote-tracking ref, and an unreachable origin each exit 1. This closes the gap that made `main` red in run `35660607848`: the falsification branches had been deleted after their runs were cited, leaving their head commits only in one clone. They are preserved as `archive/falsify/*`.

## Related, not a guard

The release `promote` job (build once, promote by retag) has also never run. Its
check is not an injected regression but a digest comparison on the first real
`v*.*.*` tag — see [`DEPLOYMENT.md`](DEPLOYMENT.md) §3b.
