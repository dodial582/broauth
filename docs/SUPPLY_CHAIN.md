# Supply Chain — Phase 8

Produced by `/engineering:deploy-checklist` Phase 8, reading `docs/CURRENT_STATUS.md`
as baseline. Per this phase's own rule ("every finding gets resolved or an
explicit documented risk-acceptance decision"), this phase applied the
low-risk fixes directly rather than only triaging — a dependency-version
bump and generating a real SBOM are mechanical, non-functional changes
with `cargo test`/`clippy`/`fmt`/`deny` as an immediate safety net, unlike
the code-level fixes Phase 11 exists for. Evidence tags: **FACT** /
**EXTERNAL** / **INFERENCE** / **UNKNOWN**.

## Findings and disposition

### 1. `chacha20 0.10.1` yanked — RESOLVED this phase

FACT: `cargo deny check` and `cargo audit` both flagged `chacha20 0.10.1`
(transitive via `rand 0.10.2` ← `broauth-token`/`sqlx-postgres`) as yanked
from crates.io, no RUSTSEC advisory. **Fixed**: `cargo update -p
chacha20@0.10.1` → `0.10.2`. Re-verified clean afterward: `cargo deny
check` — 0 yanked warnings (was 1); full safety sweep — `cargo test
--workspace` 124 passed/0 failed/6 ignored (unchanged), `cargo clippy
--workspace --all-targets -- -D warnings` clean, `cargo fmt --check`
clean.

> **Dated snapshot (reconciliation 2026-09-21):** this count is from this document's own revision, not current. At the RC1 commit `db4d342`, `cargo test --workspace` is **264 passed, 0 failed, 35 ignored** (CI run `34915004022`).

### 2. 23 duplicate dependency versions — explicit risk-acceptance, mechanically re-confirmed

FACT: same 23 crates as every prior citation (`base64`, `block-buffer`,
`chacha20` — no longer duplicated as a *yanked* version but the version
split itself remains, `const-oid`, `cpufeatures`, `crypto-common`,
`curve25519-dalek`, `digest`, `fiat-crypto`, `getrandom`, `hashbrown`,
`hkdf`, `hmac`, `hybrid-array`, `rand`, `rand_core`, `sha2`, `syn`,
`thiserror`, `thiserror-impl`, `tower-http`, `untrusted`, `windows-sys`),
each with exactly 2 resolved versions in `Cargo.lock`.

**New this phase — mechanically tested, not assumed**: ran a full
workspace `cargo update` (7 packages bumped to latest semver-compatible
patch versions: `combine`, `cpufeatures`, `hyper`, `indexmap`, `rand`
0.8.7→0.8.8, `syn`, `uuid`). Duplicate count before and after: **23, both
times, unchanged.** This confirms the duplication is genuinely structural
— different parts of the dependency graph require different *major*
lines (e.g., `rand 0.8.x` vs `rand 0.10.x`; `base64 0.22.x` vs `0.23.x`),
not simply "behind latest." No patch-level update can consolidate a major
version split; that would require an upstream dependency (not broauth's
own code) to migrate.

**Risk-acceptance, explicit**: `deny.toml`'s `[bans] multiple-versions =
"warn"` is a deliberate, already-documented policy choice, not an
oversight — re-confirmed this phase, not merely re-cited. Rust's own
per-version namespacing means two versions of one crate do not collide or
conflict at runtime the way they might in ecosystems without that
property. **Accepted as-is.** Revisit only if a specific duplicated crate
later carries a real advisory in one version but not the other — none do
today (see cargo audit results below).

### 3. `RUSTSEC-2023-0089` (`atomic-polyfill`, unmaintained) — unchanged, already justified

FACT: `cargo audit` (freshly run this phase) and `cargo deny check` both
still surface exactly this one advisory, already documented with dated
reasoning directly in `deny.toml`'s `[advisories] ignore` list — verified
present and unchanged this phase (not re-derived from scratch, `deny.toml`
itself already records that `cargo update -p heapless --dry-run` found no
compatible newer version within `frost-core`'s own constraint). **No new
remediation available**; nothing in broauth's own code can remove this —
it is `frost-core`'s own transitive dependency choice. Accepted, unchanged.

### 4. No SBOM tooling — RESOLVED this phase

FACT: no SBOM tooling existed anywhere in the repo or CI, confirmed absent
in every prior phase this program touched. **Fixed**: installed
`cargo-cyclonedx` (`cargo install cargo-cyclonedx --locked`, a dev-tool
install, not a project dependency) and generated a real CycloneDX 1.3 SBOM
for every workspace crate: `docs/sbom/*.cdx.json` (8 files — `broauth-server`
alone lists **348 components**, `broauth-cli`/`broauth-signer` similarly
substantial given they pull in the same crypto stack). Not wired into CI
this phase (a real, separate follow-up — the SBOM would go stale the
moment `Cargo.lock` changes again without a CI step regenerating it;
recommended for Phase 13, not applied unilaterally here since it touches
`.github/workflows/ci.yml`, a decision with broader CI-time-budget
implications beyond this phase's scope).

## License review

FACT: `deny.toml`'s `[licenses] allow` list is permissive-only — `MIT`,
`Apache-2.0` (+ LLVM exception), `BSD-2-Clause`, `BSD-3-Clause`, `ISC`,
`Unicode-3.0`, `Zlib`, `CDLA-Permissive-2.0` (the last one specifically
and correctly scoped, per its own inline comment, to `webpki-roots`'
bundled root-certificate *data*, not code) — consistent with the
workspace's own stated `MIT OR Apache-2.0` dual license. No copyleft
license is allowed. `cargo deny check` mechanically verifies all 436
crate dependencies against this list every run — re-confirmed clean
(`licenses ok`) this phase; not manually re-audited crate-by-crate, since
that is exactly the check this tool exists to do correctly and repeatably.

## Source review

FACT: `deny.toml`'s `[sources]` restricts registries to the official
`crates.io` index only (`allow-registry =
["https://github.com/rust-lang/crates.io-index"]`); unknown
registries/git sources both set to `warn`. `cargo deny check` reports
`sources ok`. No arbitrary git dependencies were found in the tree.

## Final sweep, this phase's own changes

FACT: `cargo test --workspace` 124 passed / 0 failed / 6 ignored
(unchanged before/after `chacha20` fix and full `cargo update`). `cargo
clippy --workspace --all-targets -- -D warnings` clean. `cargo fmt
--check` clean. `cargo deny check`: `advisories ok, bans ok, licenses ok,
sources ok`, 0 yanked-crate warnings (was 1), 23 duplicate-version
warnings (unchanged, structural, explicitly accepted per above).

> **Dated snapshot (reconciliation 2026-09-21):** this count is from this document's own revision, not current. At the RC1 commit `db4d342`, `cargo test --workspace` is **264 passed, 0 failed, 35 ignored** (CI run `34915004022`).

## Summary

| Finding | Disposition |
|---|---|
| `chacha20 0.10.1` yanked | **Resolved** — updated to 0.10.2, full sweep clean |
| 23 duplicate dependency versions | **Explicit risk-acceptance** — confirmed structural via a real `cargo update` test, not assumed; existing `deny.toml` policy re-validated as correct |
| RUSTSEC-2023-0089 (`atomic-polyfill`) | **Unchanged, already justified** — no remediation available upstream |
| No SBOM | **Resolved** — real CycloneDX SBOMs generated for all 8 workspace crates, `docs/sbom/` |
| Licenses | **PASS** — permissive-only allow-list, mechanically verified against all 436 dependencies |
| Sources | **PASS** — crates.io only, no unexpected git dependencies |

No finding was silently suppressed. `git status` after this phase shows
`Cargo.lock` modified (the version bumps) and `docs/sbom/` added — both
real, reviewable changes, not yet committed (same open question as every
other uncommitted change this program has produced — a user decision, not
this phase's to make unilaterally).
