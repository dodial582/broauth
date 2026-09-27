# Audit Package — BroAuth v1.0.0-RC1

One page for an external reviewer. It assembles existing evidence and links to
it; it makes no new claims. **Readiness gate: `NO-GO — audit`.** Nothing here has
been externally reviewed — see "Never externally reviewed" below.

This is a historical RC1 evidence package. Current six-component completion and
consumer verification follow [RELEASE_CONTROL_PLANE.md](RELEASE_CONTROL_PLANE.md):
one verified signed OCI release-set, immutable component digests and separate
required evidence classes. The historical image signatures below do not qualify
an RC1 artifact as a completed set under that policy.

## The exact artifact under review

- **Git tag:** `v1.0.0-RC1` (GitHub prerelease) at commit
  `db4d3424a65c9888339a5a0ef9ec846495a2dc09` on `main`.
- **Images** (GHCR, `ghcr.io/dodialfayed583-source`), multi-arch (linux/amd64 +
  linux/arm64), signed keyless with Sigstore/cosign bound to
  [`.github/workflows/release.yml`](../.github/workflows/release.yml):

  | Image | Authoritative digest (built + tested) | `1.0.0-RC1` tag digest |
  |---|---|---|
  | `broauth-server` | `sha256:eaea8c286d6c6d2660ab559127521ec0fd290c7b31986b846a42ca14c6abd7c1` | `sha256:fc85b64ed2f43adafac93288d9c8b3545e6a85d743585187c2d2e240a6622bd2` |
  | `broauth-signer` | `sha256:2b888e3fa1c3582d872a2f23122052174b40cefe7bfce34a5fdaefc7918d2082` | `sha256:a8407444511ee9ff88e500d28c33e4cd3c301d2aebd7dbfc9fb213f43e0dae69` |

  The two digests per image were verified **equivalent** — the per-architecture
  runtime image manifests are byte-identical; the index differs only in
  build-provenance/SBOM attestations ([`DESIGN_DELTA.md` #167](DESIGN_DELTA.md)).
  The authoritative (`eaea…`/`2b88…`) digests are the ones that were tested.

- **Access (current):** these GHCR packages are **private**. An unauthenticated
  `docker pull` / `cosign verify` fails — GHCR issues no anonymous pull token
  (HTTP 401). To make this package usable by an external reviewer the owner must
  either set each container package's GHCR visibility to **public** (per-package,
  independent of repo visibility; public GHCR packages are free and unaffected by
  the Actions billing state) or grant the reviewer `read:packages` access. Until
  then, the digests below are a reference, not a fetchable artifact.

- **Verify a signature** (once access exists):
  ```bash
  cosign verify ghcr.io/dodialfayed583-source/broauth-server@sha256:eaea8c286d6c6d2660ab559127521ec0fd290c7b31986b846a42ca14c6abd7c1 \
    --certificate-identity-regexp '^https://github.com/dodialfayed583-source/broauth/.github/workflows/release.yml@' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

  *The owner in that command is deliberately the old one, and stays.* A keyless
  Sigstore signature binds to the workflow that produced it, so this RC1 image -
  built and signed by `release.yml` in `dodialfayed583-source/broauth` - verifies
  against that identity and no other. Re-pointing the regexp at the repository's
  current owner (`dodial582/broauth` since the 2026-09-23 mirror, DESIGN_DELTA
  #182) would make a genuine signature fail. Images published **after** that
  mirror carry the `dodial582/broauth` identity instead;
  the historical release-attack harness derived identity from each image's owner.
  The current `scripts/release-attack.sh` instead requires the dedicated completed
  release-set and exact current policy identity. It cannot adopt this historical
  RC1 pair as a current six-component release.

## What to review, and where it is

| Area | Document |
|---|---|
| What the system is, and its design | [`SYSTEM_ARCHITECTURE.md`](SYSTEM_ARCHITECTURE.md), [`DESIGN_SUMMARY.md`](DESIGN_SUMMARY.md) |
| Protocol (OPAQUE + FROST-Ed25519 + DPoP + OIDC) | [`PROTOCOL_SPEC.md`](PROTOCOL_SPEC.md), [`PROTOCOL_CONFORMANCE.md`](PROTOCOL_CONFORMANCE.md) |
| **Threat model** | [`THREAT_MODEL.md`](THREAT_MODEL.md) |
| Security invariants the code must hold | [`SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md) |
| **DPoP verifier contract** (shared, cross-implementation) | [`DPOP_VERIFIER_CONTRACT.md`](DPOP_VERIFIER_CONTRACT.md) + corpus `tests/fixtures/dpop-contract.json` |
| **Readiness** (measure/verify/red-team) | [`PRODUCTION_READINESS.md`](PRODUCTION_READINESS.md) |
| **Audit matrix + gap list** | [`EXTERNAL_AUDIT_MATRIX.md`](EXTERNAL_AUDIT_MATRIX.md), [`AUDIT_BRIEF.md`](AUDIT_BRIEF.md) |
| Supply chain (SBOM, provenance, digest pinning) | [`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md), [`sbom/`](sbom/) |
| Findings ledger (measurement vs inference, every delta) | [`DESIGN_DELTA.md`](DESIGN_DELTA.md) |
| Kubernetes deployment (live-validated on kind) | [`../deploy/kubernetes/README.md`](../deploy/kubernetes/README.md), [`DEVOPS_HANDOVER.md`](DEVOPS_HANDOVER.md), `DESIGN_DELTA.md` #165 |
| Release procedure (build-once, promote-by-retag) | [`DEPLOYMENT.md` §3b](DEPLOYMENT.md), `DESIGN_DELTA.md` #167 |
| Disaster recovery (planned, not proven) | [`DISASTER_RECOVERY.md`](DISASTER_RECOVERY.md) |
| Incident/operational findings | [`INCIDENT_REPORT.md`](INCIDENT_REPORT.md), [`RUNBOOK.md`](RUNBOOK.md), [`OPERATIONS.md`](OPERATIONS.md) |

## Evidence that exists (internal only)

All of the following is self-generated and recorded in `DESIGN_DELTA.md`; none is
third-party. The published, signed images were pulled, deployed and exercised
(register → OPAQUE login → DPoP-bound token → userinfo → FROST-signed ID token
verified against the live JWKS) (#163, #167); the Kubernetes base was run on a
live kind + Calico cluster with DKG, NetworkPolicy isolation and RO-rootfs
exercised (#165); the login-page CSP/guardrail was checked in a real browser
(#166, #167).

### Which guards have actually been observed failing — traced to runs

Corrected 2026-09-21. An earlier version of this page said the policy-sandbox
and DPoP-verifier guards "have been observed failing on an injected regression
in CI". **Neither has.** ~~Six guards~~ *(that was true until 2026-09-21)*; every entry below is traced to a commit or an
Actions run ID; "never" means no run on record, not an unexamined gap.

**Update 2026-09-22: all eight guards have now been observed failing in CI on
an injected regression** - nine injections (two for the reference guard), each
in its own PR or dispatch on `reasonable582-collab/broauth`, each failing at the
predicted job and step with the predicted message, against a fully green
baseline (`35645360686`, all 11 jobs). The PRs were closed unmerged and the
branches deleted. Full record: `DESIGN_DELTA.md` #174.

| Guard | Failed locally (commit) | Failed in CI (run ID) | Why never |
|---|---|---|---|
| Policy sandbox — `scripts/check-policy-sandbox.sh` | `effd657` — `#[ignore]`ing one test exits 1 | ~~**never**~~ → **`35648001772`** (PR #1, 2026-09-21), job `fmt, clippy, test`, step `policy sandbox falsification suite ran, and none were skipped`: `FAIL: 1 sandbox test(s) are #[ignore]d. These must always run.` and `FAIL: only 10 sandbox tests passed, expected at least 11.` As predicted, the bare `#[ignore]` also turned the ignore-reason job red (`sandbox_tests.rs:45`). | *(History — why it had never failed in CI before 2026-09-21:)* Green in every run in which the step executed: 14 of the 15 runs whose `fmt, clippy, test` job executed (`34784447906` through `34997496291`; e.g. `34915004022`, log L48443: "11 sandbox falsification tests ran and passed"). In `34837902773` (`1dcc1e5`) it was **skipped** because `cargo clippy` failed first; in `34782800068` the job executed 0 steps. No injected regression was ever pushed to CI. |
| DPoP verifier suites — `scripts/check-verifier-tests.sh` | `ce9fb47` — skipping one Node test, or deleting one Python test, turns it red | ~~**never on an injected regression**~~ → **`35648007859`** (PR #2), job `fmt, clippy, test`, step `verifier regression suites ran, and none were skipped`: `FAIL: 1 Node test(s) were skipped. These must always run.` (18 tests, 17 pass, 1 skipped). | *(History — why it had never failed in CI before 2026-09-21:)* That red was the guard refusing a run it could not verify: Node 20 printed TAP instead of the spec summary, so the guard reported `FAIL: no test summary from node --test - the suite did not run at all` (log L8053); the tests themselves were not failing. Fixed by `9a7774a`, a harness-only change. No regression was ever injected in CI. |
| K8s manifest assertions — `scripts/check-k8s-manifests.sh` | `b1c87e3` — reverting the DKG init to `/bin/sh` exits 1 | ~~**never — never executed at all**~~ → **`35648013255`** (PR #3), job `k8s manifest static assertions (cluster-free)`: `FAIL: DKG wait-for-signers uses /dev/tcp under '/bin/sh', not /bin/bash.` (The same run's `cargo test` also failed on an unrelated wall-clock flake; see DESIGN_DELTA #174.) | *(History — why it had never failed in CI before 2026-09-21:)* Introduced in `b1c87e3`, whose run (`35050267620`, 2026-09-16T03:02Z) was the first billing-blocked run. The falsification PR's run `35050386642` executed 0 steps. |
| Committed-secret scan — `scripts/check-no-secrets.sh` | `017ad64` — an age key in `docs/RUNBOOK.md` exits 1 naming the file; a vacuous regex fails its control and the checks-run count | ~~**never — never executed at all**~~ → **`35648018189`** (PR #4), job `committed-secret scan (allowlist-based)`: `FAIL[age-key]: secret-shaped content outside the allowlist:` naming `docs/RUNBOOK.md:251` (a synthetic, invalid key). | *(History — why it had never failed in CI before 2026-09-21:)* Introduced in `017ad64` (2026-09-20); its run `35528384753` executed 0 steps. |
| Compose restart policy — `scripts/check-compose-restart.sh` | `a6b5134` — removing `signer2`'s `restart:` policy turns it red (DESIGN_DELTA #159) | ~~**never**~~ → **`35648022111`** (PR #5), job `fmt, clippy, test`, step `every long-running compose service restarts after a crash`: both predicted lines, `FAIL -f docker-compose.yml: no restart policy on signer2 (restart: None)` and the pg-ha overlay's. | *(History — why it had never failed in CI before 2026-09-21:)* Green in all 15 runs whose `fmt, clippy, test` job executed (`34784447906` through `34997496291`); in `34782800068`, the first run to include it, that job executed 0 steps. No injected regression was ever pushed to CI. *(Row added 2026-09-21: this guard was missing from the table's first version.)* |
| Scheduled advisory scan — `.github/workflows/advisories.yml` | `a226a8a` — removing the real `RUSTSEC-2023-0089` ignore gives `advisories FAILED` | ~~**never — never executed at all**~~ → **`35648049561`** (dispatched on branch `ci-falsify-advisories`, no PR), step `cargo deny check advisories`: `error[unmaintained]: atomic-polyfill is unmaintained`, `ID: RUSTSEC-2023-0089`, `advisories FAILED`; the next step opened tracking issue #9 (`Scheduled advisory scan failed on main`), which was then closed. | *(History — why it had never failed in CI before 2026-09-21:)* Five runs on record (dispatch `35071454530`, schedules `35218655594`, `35340984720`, `35440098471`, `35508698772`); every one executed 0 steps. |
| Ignore reasons — `scripts/check-ignore-reasons.sh` | 2026-09-21 (DESIGN_DELTA #171) — a bare `#[ignore]`, an empty reason, a broken classifier and a zero-file scan each exit 1 | **`35648027401`** (PR #6), job `every #[ignore] carries a reason`: `FAIL: #[ignore] without a reason` naming `crates/broauth-server/tests/proxy_tls_live_docker.rs:512` | Added after RC1. *(Row added 2026-09-22.)* |
| Cited references exist — `scripts/check-references.sh` | 2026-09-21 (DESIGN_DELTA #171) — a fabricated hash, a 0-step run cited as evidence, an unrecorded run, a stale allowlist entry and a shallow clone each exit 1 | **`35648032144`** (PR #7): `FAIL: <the plan's fabricated hash> is exempt only in docs/CI_FALSIFICATION_PLAN.md but is cited at docs/OPERATIONS.md:146` (the hash itself is quoted only in the plan, the one file the allowlist exempts); and **`35648037336`** (PR #8): `FAIL: run 35050386642 executed 0 steps but is cited as evidence at docs/OPERATIONS.md:146 without saying so` | Added after RC1; it also caught a real gap on its first CI run (`35641954403`, a cited run's head commit missing from the new repository). *(Row added 2026-09-22.)* |

**The one guard that has been observed red in CI on a real defect** is the
push-gate `cargo deny` job, which failed on the genuine advisory
RUSTSEC-2026-0285 (rustls) with no code change: runs `34871723545` (`9f91cb4`),
`34875356191`, `34876276953`, `34889544080` and `34913925568`. That was a real
advisory, not an injected regression, and it is why the scheduled scan exists.

*Where these runs live:* every run ID on this page up to `34997496291`, and the 0-step runs after it, is on the old repository `dodialfayed583-source/broauth` (old repository, private, not publicly reachable); runs from `35641574726` on are on `reasonable582-collab/broauth`. `docs/evidence/actions-runs.tsv` records the repository of every cited run. *(Added 2026-09-22.)*

**When CI stopped.** The last run that executed any step was `34997496291`
(`26884e0`) at **2026-09-15T16:50Z** (73 steps, success). The first that did not
was `35050267620` (`b1c87e3`) at **2026-09-16T03:02Z**. Every run since — 10 CI
and 5 advisory runs — executed **0 steps**, each annotated "The job was not
started because recent account payments have failed or your spending limit needs
to be increased." So "never in CI" for the last three rows means *introduced
after the billing block*, not *tried and missed*.

**Actions executes again — on the new repository.** On 2026-09-22 the project
moved to `reasonable582-collab/broauth` (DESIGN_DELTA #171, #173). The first
run there, `35641574726` (the advisory scan, dispatched by hand, 2026-09-21T18:55Z
UTC), executed 7 of its 8 steps and succeeded - the first executing run since
`34997496291`. It is a green run, not a falsification: every "never in CI"
cell in the table above still stands until the plan in
[`CI_FALSIFICATION_PLAN.md`](CI_FALSIFICATION_PLAN.md) is carried out.

## Never externally reviewed — read before relying on anything above

- **No independent third-party cryptographic audit** of the OPAQUE, FROST
  threshold-Ed25519, or DPoP implementations has been performed. This is the
  reason the gate is `NO-GO — audit`; it is the purpose of this package.
- The empirical validation is **self-run on a single developer host / a
  disposable kind cluster**, not a production environment, and is not independently
  reproduced.
- **No saturation ceiling has been measured, anywhere.** Sustained throughput
  *was* measured, in Docker Compose with the rate limiters moved aside: 1,795
  token refreshes/s and 9.84 logins/s at 0.00% errors (`DESIGN_DELTA.md` #140,
  #143). In every case the load generator broke before the server did, so the
  server's ceiling is UNKNOWN (#140, #143). On Kubernetes, per-IP rate limiting
  prevented single-source saturation, so the `resources` limits are a safety
  envelope, not a measured ceiling (#165). *(Scope clarified 2026-09-21: this
  bullet read "capacity was not measured", which contradicted the README's
  measured throughput.)*
- **Disaster recovery is planned, not proven, for Kubernetes** — no RPO/RTO has
  been measured there ([`DISASTER_RECOVERY.md`](DISASTER_RECOVERY.md)). In Docker
  Compose, two database-restore runs measured ~~**RTO 20.29 s**~~ → **RTO 20.88 s**
  (`465a77b`, 2026-09-04, `DESIGN_DELTA.md` #145) and **RTO 20.29 s** (re-run
  at `0d23715`, 2026-09-07, recorded only in
  [`OPERABILITY_DRILLS.md`](OPERABILITY_DRILLS.md)), each restoring a `pg_dump`
  taken moments before the database volume was destroyed — the recovery time
  for an ideal, fresh dump, not a realistic outage. A key-volume restore
  measured **RTO 14.97 s** (#145). Against the **RC1 images** (2026-09-21), the
  committed timed drill `operability_drills.rs::drill_restore_timed` measured
  **RTO 4.50 s, 4.40 s, 4.43 s** on a fresh ~45 KB database (#172) — faster
  mainly because there was almost nothing to restore, so not comparable. *(Corrected 2026-09-21: this bullet said
  "one drill measured RTO 20.29 s" and cited #145, which records 20.88 s.)* **RPO is
  undefined everywhere:** nothing schedules a backup and there is no
  point-in-time recovery (#130, #145). *(Scope clarified 2026-09-21: this bullet
  read "no RPO/RTO has been measured", which contradicted the README's RTO.)*
- The Kubernetes manifests reached the coordinator by port-forward, **not a real
  ingress-nginx**; Postgres HA is not yet templated for Kubernetes (#156, #165).
  In Docker Compose, the default stack runs one Postgres; the optional Patroni
  overlay runs three and its primary-kill failover was drilled — writes resumed
  in 21.8 s (#156), and in three runs on the released images in 21.2 s, 20.8 s
  and 22.7 s with 0 acknowledged writes lost (0/35, 0/35, 0/34; #163).
- The release **`promote` (build-once, retag) path has never run in CI** (the
  account's GitHub Actions billing is blocked): it is locally proven and
  fail-closed, but unobserved — the first `v*.*.*` tag after billing is restored
  must be watched and its digest compared (`DEPLOYMENT.md` §3b, `DESIGN_DELTA.md`
  #167).
- The committed-secret verification covered the **linux/amd64 images only**.
  A binary-inclusive scan of `broauth-server`/`broauth-signer` `1.0.0-RC1`
  found no age private key, but the **linux/arm64 images were not separately
  scanned** (`docs/DESIGN_DELTA.md` #168). To close it, run the same scan
  against the arm64 digest on an arm64 host (or under emulation):
  `docker run --rm --platform linux/arm64 --entrypoint sh <image>@<arm64-digest> -c`
  `'for d in /build /usr /etc /opt /srv /var /root /home /app /secrets /lib /bin /sbin; do`
  `[ -e "$d" ] && grep -raoE "AGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{20}" "$d"; done'`
  — expect no output.
- Build-provenance attestations are **not persisted for this private repository**
  (a GitHub limitation); the cosign signatures and the buildx SBOM/provenance are
  (#162, #163).
