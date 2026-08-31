# Security-Critical Review — Phase 2

Produced by `/engineering:deploy-checklist` Phase 2, reading `docs/CURRENT_STATUS.md`
and `docs/RELEASE_TRIAGE.md` as baseline. Evidence tags: **FACT** (source
read or live-verified this phase) / **EXTERNAL** / **INFERENCE** / **UNKNOWN**.

This phase re-traces the untrusted-input → ... → final-authorization chain
by reading current source directly — not by re-citing
`docs/COORDINATOR_AUTHORIZATION_REVIEW.md` and `docs/INTERNAL_AUDIT.md` as
settled. Where they hold up, they're cited with fresh confirmation. Two
things this phase found that neither prior document stated as clearly as
their severity warrants are flagged explicitly below (§3, §6).

## 1. The trace, re-verified against current source

`untrusted input → claim → provenance → authorization → signing
authorization → coordinator → signer authorization → threshold signing →
artifact → verifier → final authorization`

**Claim origin / provenance (FACT, re-read this phase):**
`crates/broauth-server/src/routes/register.rs`'s `claims_as_map` is still
the single choke point both `register_finish` and `recovery::redeem`
funnel through (`recovery.rs` imports it directly, doesn't duplicate it).
It rejects `role`/`admin_id`/`jkt` by key presence (and `role`'s *value*
against `"admin"` specifically, per `docs/DESIGN_DELTA.md` item 98's
correction) and, since the NUL-byte fix, any claim containing an embedded
NUL byte at any nesting depth. `bin/admin-setup.rs` is confirmed (read in
full this phase) to construct `claims` directly in Rust from local,
operator-controlled values — it never calls `claims_as_map`, so the one
legitimate admin-issuance path is structurally separate from the
unauthenticated HTTP boundary.

**Signing authorization → coordinator (FACT, `credential.rs`, read this
phase):** `issue_credential_with_lifetime` builds the signed `message` via
`broauth_signing_input::credential_signing_bytes(device_pk, suite_id,
&claims, issuer_key_version, issued_at, expires_at)` from the *same owned
`claims` value* that was just validated by `claims_as_map` one call frame
up — no re-fetch from a mutable store between validation and signing, so
there is no TOCTOU window for claims to be swapped between the two. The
constructed `message` bytes are what actually gets signed; `verify_credential`
runs the identical construction in reverse to check a presented credential's
signature — same function, both directions, so validation and the signed
artifact cannot silently diverge in what they each consider "the claims."

**Coordinator → signer authorization → threshold signing (FACT,
`crates/broauth-signer/src/routes/sign.rs`, `auth.rs`, read this phase —
new ground beyond what either prior review covered):** this is the phase's
main finding. `POST /sign/round1` and `POST /sign/round2` perform exactly
three checks: (1) `BearerAuth` — the caller's `Authorization: Bearer`
header must constant-time-match *this signer's own* configured token; (2)
a real DKG `key_package` exists; (3) for round2, `ceremony_id` maps to
real, single-use nonces stored from round1 (a second call with the same
`ceremony_id` gets `UnknownCeremony`, not a second share — enforced by
`state.take_signing_nonces` removing the entry). **Neither handler inspects
the content of `signing_package` (i.e., what message is being signed) in
any way.** A signer with a real key package and a valid bearer token signs
whatever `SigningPackage` the coordinator sends it. This is correct FROST
protocol design, not a bug — signers prove threshold participation, not
message legitimacy — but it means the phase's own framing is exactly
right: **"a valid signature must not imply the artifact was authorized" is
true here by construction, not merely by convention.** The entire
authorization guarantee for what gets signed lives in exactly one place —
the coordinator's `claims_as_map` — confirmed to be the only such place by
`docs/COORDINATOR_AUTHORIZATION_REVIEW.md`'s exhaustive grep of every
`issue_credential*`/`build_id_token` call site, re-spot-checked this phase
against current `credential.rs`.

**Verifier → final authorization (FACT):** `admin::AdminSession` (per
`docs/COORDINATOR_AUTHORIZATION_REVIEW.md`, not re-read line-by-line this
phase, no evidence of drift) reads exactly the three reserved claim keys by
exact-match, the same semantics `claims_as_map`'s blacklist enforces on the
write side — `docs/INTERNAL_AUDIT.md` Track 2 already proved these two
independently-implemented checks can't drift apart for any tested
case/whitespace/Unicode/nesting variant.

## 2. Per-signer independence at the authentication layer (FACT, confirmed this phase)

Each signer has its **own**, independent bearer token
(`docker-compose.yml` lines 60/80/100 — three distinct values), and the
coordinator's `SignerConfig` (`frost_config.rs`) holds one `bearer_token`
per configured signer, used individually
(`credential.rs:220,258`, `dkg_setup.rs:84,97,122,159`). Compromising one
signer's bearer token does not grant access to another signer's HTTP API.
This part of "signer independence" is genuinely correctly implemented.

## 3. What "signer independence" does NOT currently cover — the main finding of this phase

`docs/OPERATIONS.md` states, in one sentence: *"Real signing happens in
`broauth-signer`, run as `max_signers` genuinely separate OS processes —
separate machines in a real deployment, separate localhost ports in
development."* This is the entire textual basis for the property the
system's (2-of-3) threshold guarantee depends on, and it is stated once,
in passing, not as a named security invariant.

**FACT, confirmed this phase**: the reference `docker-compose.yml` — the
file every new operator will run first, per its own quickstart comment —
runs `signer1`, `signer2`, and `signer3` as three containers **on the same
Docker host, under the same Docker daemon**. `BROAUTH_AGE_IDENTITY` for
each signer (the key that decrypts that signer's persistent FROST key
share at rest) is a **plaintext environment variable in the same single
compose file**, alongside the other two signers' identities and the
coordinator's own. `SIGNER_BEARER_TOKEN` for all three is likewise
plaintext in that one file.

**What this actually means**: this system's core security property —
that no single compromise can produce a valid signature, because
`min_signers = 2` of 3 independent shares are required — reduces, in the
reference deployment topology, to **whether one artifact (`docker-compose.yml`)
and one host (whatever runs `docker compose up` on it) are compromised**.
Anyone who can read that one file already has every credential needed to
decrypt all three signers' key shares; anyone who compromises that one
host already has filesystem access to all three signers' persistent
volumes. The threshold property is real and correctly implemented at the
*protocol* level (§4 below), but the reference *deployment topology*
provides none of the isolation the threat model requires, and the one
sentence in `OPERATIONS.md` documenting this is easy to miss and does not
say so explicitly.

**This is not a code bug** — nothing here is a defect to patch. It's a
deployment requirement that is currently under-stated relative to how much
of the system's actual security rests on it. Recommendation for Phase 13:
elevate this from a passing sentence in `OPERATIONS.md` to an explicit,
named, impossible-to-miss requirement (a `docs/SECURITY_INVARIANTS.md`
entry — see below — plus a loud callout in `DEPLOYMENT.md`), and make
clear that `docker-compose.yml` is a development/test convenience whose
signer-colocation and shared-file secrets are explicitly **not** a
security-equivalent stand-in for how signers, their bearer tokens, and
their AGE identities must be provisioned and separated in a real
deployment (separate hosts/accounts/regions, secrets injected per-signer
via a secrets manager, never checked in or shared across signers).

## 4. Threshold math itself — compromise scenarios

**One compromised signer (FACT, existing test, re-confirmed present this
phase — `byzantine_signer_tests`, in the 124-passed baseline):** a
malformed share, and a well-formed-but-wrong-key share, are both rejected
by `aggregate()`'s own verification, with the culprit identified. A lone
signer's share is never sufficient to forge a group signature —
`docs/INTERNAL_AUDIT.md` Track 3's `a_single_signer_alone_cannot_produce_a_valid_signature`
proves this for the extreme case directly (min_signers − 1 = 1, not just
2).

**`min_signers` (2 of 3) signers compromised — EXTERNAL, standard
threshold-cryptography property, not specific to this codebase:** this is
where the guarantee genuinely ends, by the mathematical definition of
(t,n)-threshold signing, not by any implementation gap here. If an
attacker obtains 2 of the 3 signers' actual key-share material (not just
HTTP access — the raw FROST share, e.g. via host/volume compromise), they
can compute a valid group signature for **any message of their choosing**,
entirely offline, without ever calling the coordinator's HTTP API,
`claims_as_map`, or any bearer token. No code in this repository can
prevent this — it is inherent to threshold signing. The only real
mitigation is genuine signer independence (§3) — this is precisely why
that property being under-documented and undemonstrated by the reference
deployment matters as much as it does.

**Compromised coordinator (FACT + INFERENCE):** the coordinator never
holds a full key share (FACT, `docs/OPERATIONS.md`, consistent with
`credential.rs`'s design — `aggregate()` runs on public commitments/shares/
`PublicKeyPackage` only). A compromised coordinator *can*, however, ask
every signer to sign an arbitrary `claims`/`message` of its choosing — the
signers will comply, because (§1) they perform no content check. This is
the confused-deputy scenario the phase asked to test for, and the honest
answer is: **the coordinator is trusted for message content by design; a
compromised coordinator can mint arbitrary, validly-signed credentials**,
limited only by whatever `min_signers` signers it can still reach and
authenticate to. This is not a new finding — it's the same property
`docs/COORDINATOR_AUTHORIZATION_REVIEW.md` was written to audit for
unauthorized-but-*coordinator-mediated* paths (and found + fixed two real
instances of) — but it is worth restating plainly here: the fix closed the
known ways an *external, unauthenticated* caller could reach that trust,
not the (unavoidable, architecturally inherent) fact that the coordinator
process itself is the sole authorization arbiter for what gets signed.

## 5. TOCTOU / races (FACT, source-verified this phase; not independently load-tested)

- **Authorization-code redemption**: `repository/authorization_codes.rs::consume`
  — a single `UPDATE authorization_codes SET consumed_at = now() WHERE
  code = $1 AND consumed_at IS NULL AND expires_at > now() RETURNING ...`.
  This is the correct, standard Postgres idiom for exactly this problem —
  a concurrent second redemption attempt on the same code cannot see it as
  valid, by Postgres's own row-level locking semantics on `UPDATE`, not
  merely by application-level probability. **UNKNOWN, gap**: no automated
  test actually fires two concurrent redemption attempts at the same live
  code and confirms exactly one succeeds — the correctness is structural
  (EXTERNAL: Postgres MVCC/locking guarantees), not empirically
  demonstrated by this codebase's own test suite. Flagged for Phase 11.
- **DPoP `jti` replay**: `repository/jti_replay.rs::check_and_record` —
  `INSERT INTO dpop_jti_replay (jti) VALUES ($1) ON CONFLICT (jti) DO
  NOTHING`, the same class of atomic, race-safe pattern, relying on the
  table's own `PRIMARY KEY`/`UNIQUE` constraint on `jti`. Same gap: no
  concurrent-replay test exists, though live 401-on-replay is proven
  sequentially (`dpop_negative_matrix_live_docker`).
- **Credential-signing claims flow (§1)**: no TOCTOU window exists by
  construction — a single owned value flows from validation to signing
  with no intervening re-fetch.

## 6. Attack-by-attack summary

| Attack | Status | Evidence |
|---|---|---|
| Replay (authz code) | Structurally prevented | FACT: atomic `UPDATE...WHERE consumed_at IS NULL`. No concurrent-load test (gap, §5). |
| Replay (DPoP jti) | Prevented, live-tested | FACT: atomic `INSERT...ON CONFLICT`; live 401 confirmed (`dpop_negative_matrix_live_docker`, `dpop_boundary_adversarial_tests` cross-user case). |
| Substitution (claims swapped between validation and signing) | Prevented by construction | FACT: single owned value, no re-fetch window (§1). |
| Confused deputy (unauthenticated input reaching a real FROST signature) | Two real historical instances found and fixed; architecturally, the coordinator remains the sole arbiter by design | FACT: `docs/COORDINATOR_AUTHORIZATION_REVIEW.md` + `claims_authorization_tests.rs` (5 tests) + `coordinator_authz_adversarial_tests.rs` (4 tests, re-run standalone this program, 4/4 pass). INFERENCE: no code-level backstop exists or can exist against a *compromised coordinator itself* — this is a named, permanent trust boundary, not a bug. |
| Privilege escalation (case/whitespace/Unicode/nesting variants) | Prevented, exhaustively tested | FACT: `docs/INTERNAL_AUDIT.md` Tracks 1–2, one real robustness bug found and fixed (NUL byte → 500), zero escalation found. |
| TOCTOU/races | Structurally sound where checked; untested under real concurrency | FACT (source) + UNKNOWN (no live concurrency test) — §5. |
| Compromised coordinator | Full compromise of what gets signed, by design; cannot mint credentials without ≥`min_signers` reachable, authenticated signers | INFERENCE, architecturally inherent — §4. |
| One compromised signer | No effect on output validity | FACT: `byzantine_signer_tests`, `a_single_signer_alone_cannot_produce_a_valid_signature`. |
| `min_signers` signers compromised (key-share level) | Full compromise — attacker can sign anything, offline, without the coordinator | EXTERNAL: inherent to (t,n) threshold cryptography, not an implementation gap. Mitigation is deployment-level signer independence, currently under-documented and undemonstrated by the reference topology — §3. |
| Stale evidence/policy | Not found | INFERENCE: all credentials carry `expires_at`, checked on every use (`verify_credential`/`AdminSession`); admin-credential revocation checked against `admin_credential_revocations`. Named residual gap already disclosed: no revocation mechanism for a leaked admin credential *before* its natural expiry (`docs/THREAT_MODEL.md` #14) — unchanged this phase. |
| Recovery abuse | Prevented | FACT: recovery funnels through the same `claims_as_map` (same protection as registration); `docs/INTERNAL_AUDIT.md` item 108 — TOTP correctly cleared post-recovery, old device's code rejected, fresh enrollment works. |
| Tenant escape | Not applicable | Single-tenant-per-deployment by construction (Phase 1, area 21, NOT-IN-SCOPE) — no tenant boundary exists to escape. |

## What remains UNKNOWN after this phase

1. No automated test proves authorization-code or DPoP-jti atomicity under
   genuine concurrent load — only under sequential/logical testing. The
   Postgres-level guarantee is EXTERNAL-grade sound; the codebase's own
   empirical proof of it is not (gap for Phase 11).
2. Signer independence (§3) is a deployment-topology property, not a code
   property — this phase cannot resolve it, only name it clearly. Whether
   any *real* production deployment of this project actually separates
   signers across trust domains is UNKNOWN — no such deployment exists yet
   to inspect.
3. `credential_signing_bytes`/`id_token_signing_input` have Kani proofs
   that are inconclusive (`docs/DESIGN_DELTA.md` items 55–59, not re-run
   this phase) — behavioral test coverage is strong, formal proof is not
   complete.
