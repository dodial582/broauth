# Internal Adversarial Audit

**This is an internal audit. It cannot replace an external one and does not close B5.** Its job was narrower and more honest than "prove the system is secure": find every bug an external auditor would find first, so they find nothing critical when they actually look. Every claim below has executable evidence attached — a test name, a real command, a real error message — not "looks correct." See "What this internal audit cannot establish" at the end for exactly why an independent review still matters regardless of what follows.

## Track 1 — Coordinator authorization invariant: FINDING (found and fixed)

Attacked every call site of `frost_sign`/`issue_credential`/`build_id_token` directly, not by re-reading the existing blacklist and asserting it looks complete. New file: `crates/broauth-server/tests/coordinator_authz_adversarial_tests.rs` (4 tests).

**What was tried:** case variants (`Admin`, `ADMIN`), whitespace (`admin `, ` admin`, `admin\n`), Unicode (zero-width space, Cyrillic homoglyph, embedded NUL), key-name case variants (`Admin_Id`, `JKT`), and nested claims (`{"outer": {"role": "admin", ...}}`) — via `register_finish` and `recovery_redeem`, both public, unauthenticated paths. Every case that produced a credential was then actually presented, with a real DPoP proof, to `GET /v1/admin/users` — the only check that matters, since rejection at registration and rejection at admin-endpoint use are two independently-implemented checks (`claims_as_map`'s blacklist vs. `admin.rs`'s `claim_str` exact-match reads) that could in principle drift apart.

**Result: no privilege escalation in any variant.** `claims_as_map`'s exact-match checks and `admin.rs`'s exact-match reads use identical semantics on both ends — a case/whitespace/Unicode variant that evades the write-side blacklist is, by the same exact-match logic, never recognized as privileged by the read-side check either. Proven directly, not inferred from reading both call sites once.

**One real bug found, not a privilege escalation — a robustness gap:** the `Admin\0` (embedded NUL byte) variant returned a bare `500`, not the expected `201`/`400`. Root-caused (not guessed): confirmed directly against the real Postgres instance (`ERROR: null character not permitted`) that `jsonb` columns reject embedded NUL bytes outright. Before this fix, a `claims` value containing a NUL byte anywhere (any nesting depth) passed `claims_as_map`, passed a real FROST signing ceremony (burning a real, single-use nonce per signer), and only then failed at the database insert — an unauthenticated, trivially-reproducible `500` with a real resource cost attached, repeatable cheaply. Fixed: `claims_as_map` now recursively rejects any claim (key or string value, any nesting depth) containing a NUL byte, returning a clean `400` before any signing ceremony runs. Verified with a genuine red-green cycle: test failed with the real `500` before the fix, passes now.

## Track 2 — Reserved-claim defense completeness: VERIFIED-SAFE

Exhaustive, not sampled: grepped every `.claims`/`claim_str` read anywhere in `broauth-server`. Exactly three privileged claims exist in the entire codebase — `role` (value `"admin"`), `admin_id` (key presence), `jkt` (key presence) — all read only by `admin.rs`'s three `claim_str` calls, nowhere else.

| Privileged claim | `register_finish` | `recovery_redeem` | OIDC token/register | `admin-setup` (operator) |
|---|---|---|---|---|
| `role == "admin"` | BLOCKED (`register_finish_rejects_self_issued_admin_role`, `register_finish_role_case_and_unicode_variants_never_grant_admin`) | BLOCKED (`recovery_redeem_rejects_self_issued_admin_role`, `recovery_redeem_role_and_key_variants_never_grant_admin`) | N/A — `build_id_token` takes only `user_id`/`client_id`/`nonce`, no `claims` parameter exists in this path (verified by reading the signature, not assumed) | N/A — claims built directly in Rust, never through `claims_as_map` |
| `admin_id` (key) | BLOCKED (`register_finish_rejects_self_issued_admin_id`, `register_finish_admin_id_and_jkt_key_case_variants_never_grant_admin`) | BLOCKED (`recovery_redeem_rejects_self_issued_admin_id`) | N/A | N/A |
| `jkt` (key) | BLOCKED (`register_finish_rejects_self_issued_jkt`, same case-variant test above) | BLOCKED (`recovery_redeem_rejects_self_issued_jkt`) | N/A | N/A |

No `OPEN` cells. Both public paths funnel through the *same* `claims_as_map` function, so there is structurally no way for them to diverge — this is a property of the current code, not a guarantee against a future call site skipping that function (see "What this cannot establish"). Dynamic client registration (`POST /v1/oidc/register`) has no scope/claims field at all — confirmed by reading the full 5-field `RegisterClientRequest` struct, not assumed.

## Track 3 — Cryptographic boundary attacks: VERIFIED-SAFE (5 new tests closing real gaps)

**Alg confusion (`broauth-token`).** Existing `attack_regressions.rs` coverage spot-checked, not trusted by test name alone — `rejects_rs256_to_hs256_style_confusion` genuinely constructs an HMAC forgery using the public key bytes as secret; `rejects_kid_not_in_registry_including_injection_style_values` genuinely tries path-traversal and SQL-injection-style `kid` strings. One real gap found: no existing test covered "a `kid` naming a real, registered key, but the token signed by a different, attacker-controlled key" (distinct from "kid not found" and "same key, tampered payload," both already covered). Added `rejects_a_valid_kid_signed_by_a_different_attacker_controlled_key` — passes, because `VerifierRegistry::verify` resolves the signing key purely from its own closed map by `kid` (confirmed by reading `verifier.rs:71-77`), never from anything in the token itself.

**DPoP.** `dpop_negative_matrix_live_docker.rs` (prior session) already covers wrong htm/htu/key, same-proof replay, stale (too-old) iat, truncated proof, token/key mismatch — all 7/7 against the live container. New file `dpop_boundary_adversarial_tests.rs` (3 tests) closes three gaps this track specifically named: **future iat** (rejected — `age` computation goes negative, outside the `0..=max_age_secs` window), **wrong-curve key** (`X25519`, `P-256`, `secp256k1`, empty string, all structurally valid JWS with a real signature — all rejected, the curve name is genuinely checked, not just key-type/signature-validity), and **cross-user jti reuse** (the schema's `jti` PRIMARY KEY has no per-user scoping — proven directly that this is enforced in practice, not just schema-shaped that way: user A's real jti, replayed by user B's own otherwise-fully-valid session, still rejected).

**FROST threshold.** `signing_requires_exactly_threshold_many_participants` (pre-existing) already proves `min_signers - 1` participants fail. Added `a_single_signer_alone_cannot_produce_a_valid_signature` — the more extreme case this track named explicitly ("can a single signer's response forge a signature"), which the pre-existing test never actually exercised (`min_signers - 1 = 2` at this project's `MIN_SIGNERS = 3` test config, never 1). Confirmed: a lone signer's share is never sufficient, independent of how small `min_signers` is configured.

## Track 4 — Untested security-surface audit: mostly false positives, 1 real gap closed

Enumerated 90 `pub`/`pub(crate)` functions across every authz/crypto/token-relevant module (`broauth-token`, `broauth-opaque`, `broauth-frost`, `broauth-signer`, plus `broauth-server`'s `admin.rs`/`dpop.rs`/`credential.rs`/`id_token.rs`/`rate_limit.rs`/`rsa_signing.rs`/`age_identity.rs`/the OIDC and register/recovery/session/login/totp routes). A naive by-name cross-reference against every test file flagged 30 as "untested." On inspection, nearly all were false positives specific to this codebase's dominant testing style — real HTTP/protocol-level integration tests that exercise internal functions through their public entry points rather than calling them by name:

- Rate-limit tier functions (`login_tier`/`admin_tier`/`default_tier`): wired as `route_layer` middleware, exercised by every test hitting a rate-limited route.
- `credential_signing_bytes`/`id_token_signing_input`: missed by a `tests/`-only grep — both have real Kani proofs (`#[cfg(kani)] mod kani_proofs`), inconclusive per `docs/DESIGN_DELTA.md` items 55–59 but a genuine verification attempt, not zero coverage.
- HTTP handlers (`get_me`, `delete_me`, `revoke_token`, etc.): tests reference these by URL path (`"/v1/me"`), not by Rust function name — confirmed 4 test files hit these routes.
- `broauth-signer` internals (DKG rounds, nonce storage, transport keys): exercised by every real DKG ceremony any integration test runs via `common::spawn_test_issuer` (used by 15+ test files) plus dedicated `e2e_real_processes.rs`/`byzantine_signer_tests.rs`.
- `sign_id_token`/`public_jwk` (RS256 mode): exercised via real HTTP against `/v1/oidc/token`/`/.well-known/jwks.json` in `rs256_tests.rs`, not called by name.

**One genuine gap found and closed:** `load_identity`'s happy path is exercised indirectly (`e2e_real_processes.rs` boots real subprocesses with a real `BROAUTH_AGE_IDENTITY`), but its failure branches — malformed identity string, wrong key type — had zero coverage anywhere. Added 4 unit tests in `age_identity.rs` targeting `parse_identity` (the pure validation logic) directly rather than `load_identity` itself, deliberately: two tests mutating the same process-global env var in the same test binary would race under cargo's default parallel execution. `load_identity`'s own env/file-reading wrapper remains happy-path-only covered — a real, named, low-priority residual gap (startup-time fail-fast logic, not attacker-reachable).

## Track 5 — Dependency and supply chain: FINDING (pre-existing, already justified, not new)

`cargo deny check`: advisories/bans/licenses/sources all clean. `cargo-audit` (not previously installed; installed for this pass) surfaces one advisory: **`RUSTSEC-2023-0089`** (`atomic-polyfill`, unmaintained) — transitive via `frost-core → heapless → postcard`, directly in the crypto path. This is **not a new finding** — it was already discovered, root-caused (confirmed via `cargo update -p heapless --dry-run` that no compatible upgrade exists within `frost-core`'s own version constraint), and explicitly documented and ignored in `deny.toml` with reasoning inline in a prior session. `cargo-audit` corroborating `cargo-deny`'s prior finding via an independent tool is itself useful confirmation, but there is no new remediation available — nothing in this project can fix it until `frost-core` itself updates its dependency.

## Final sweep

`cargo test --workspace`: **115 passed, 0 failed** (up from 102 at the start of this pass — 13 new tests added across all five tracks). `cargo clippy --workspace --all-targets -- -D warnings`: clean. `cargo fmt --check`: clean.

## New tests added, by file

| File | Tests | Proves |
|---|---|---|
| `crates/broauth-server/tests/coordinator_authz_adversarial_tests.rs` (new) | 4 | Case/Unicode/whitespace/nested-claim variants never grant real admin access, end-to-end through a real admin-protected endpoint |
| `crates/broauth-server/tests/dpop_boundary_adversarial_tests.rs` (new) | 3 | Future `iat`, wrong-curve `jwk`, and cross-user `jti` reuse are all rejected |
| `crates/broauth-frost/tests/correctness.rs` | +1 | A single signer's share alone can never produce a valid group signature |
| `crates/broauth-token/tests/attack_regressions.rs` | +1 | A valid, registered `kid` signed by a different attacker-controlled key fails signature verification |
| `crates/broauth-server/src/age_identity.rs` | +4 | Age identity parsing correctly rejects garbage, empty strings, and public keys presented as identities |
| `crates/broauth-server/src/routes/register.rs` (production fix, not a test file) | — | `claims_as_map` now rejects embedded NUL bytes recursively, closing the Track 1 finding |

## Findings summary

| # | Track | Severity | Status |
|---|---|---|---|
| 1 | 1 | Robustness (unauthenticated 500, real resource cost, not privilege escalation) | **Fixed** — `contains_null_byte` check added to `claims_as_map`, red-green verified |
| 2 | 5 | Supply chain (unmaintained transitive dependency) | **Pre-existing, already justified** — no new remediation available, documented in `deny.toml` |

No privilege-escalation, alg-confusion, DPoP-bypass, or FROST-threshold finding survived any attempt in this pass.

## What this internal audit cannot establish

This audit was conducted by the same author (the same AI assistant, across the same overall session lineage) that designed and built the system it just attacked. That is a real, structural limitation, not a disclaimer of convenience:

- **Same blind spots.** Whatever assumptions shaped the original design of `claims_as_map`, the admin-credential model, or the DPoP freshness window are the same assumptions this audit reasoned from when deciding what to attack. An auditor who never saw the design rationale is more likely to question a premise this audit took for granted.
- **No independent incentive structure.** A commissioned external audit has a professional and often contractual obligation to find problems; this pass had no comparable pressure beyond the instructions it was given, and could not be second-guessed by a colleague with a different specialty or a fresh reading of the threat model.
- **Confirmation bias on the fix it already knows about.** Track 1 and 2 largely re-verified a blacklist this same lineage designed, built, and previously fixed a real vulnerability in (`docs/COORDINATOR_AUTHORIZATION_REVIEW.md`). Proving that specific, already-known design holds up under new attack variants is real evidence, but it is not the same as a reviewer approaching the invariant with no prior investment in that specific mechanism being correct.
- **Cannot audit the audited primitives' own internals.** This project correctly delegates to `opaque-ke`, `frost-ed25519`, and `ed25519-dalek` rather than hand-rolling cryptography, and this pass trusted those libraries' own external audits rather than re-verifying their internals — appropriately, but that trust is inherited, not independently earned by this audit.
- **Kani's inconclusive result is still inconclusive.** Four real, documented CBMC resource-exhaustion failures (`docs/DESIGN_DELTA.md` items 55–59) mean the coordinator-authorization invariant has never been machine-proven end-to-end — this pass added behavioral test coverage around that same invariant, which is real evidence at the "did we test the cases we thought of" level, not a substitute for either a completed formal proof or a human auditor's own enumeration of cases this pass didn't think of.
- **No infrastructure-level or operational red-teaming.** This pass attacked application logic exclusively — it did not attempt infrastructure misconfiguration, timing side-channel measurement (already named as a real, open gap in `docs/AUDIT_SUMMARY.md`), social engineering, supply-chain compromise of the build pipeline itself, or physical/operational security around real deployed secrets.

**Internal audit raises confidence. It does not replace independent review.**

```
RELEASE GATE: NOT READY — external audit still required
```
