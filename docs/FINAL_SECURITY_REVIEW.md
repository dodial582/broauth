# Final Security Review — Phase 13

**Correction, 2026-08-31** (`docs/DESIGN_DELTA.md` #114): every reference
below to "DPoP `ath`/`Authorization` binding — found, NOT fixed" (this
document's own former blocker #1, its single most severe finding) is now
fixed and live-verified against the real, redeployed container -
`tests/dpop_negative_matrix_live_docker.rs`, 13 negative cases plus a
positive control, all correct. `docs/SECURITY_RELEASE_MATRIX.md` and
`docs/SECURITY_INVARIANTS.md` #9a carry the corrected, current status;
this document's own historical text is kept in place below, not rewritten,
per this project's own documentation convention.

Produced by `/engineering:deploy-checklist` Phase 13, the closing document
of a 13-phase production-readiness program (`docs/CURRENT_STATUS.md`
through `docs/DESIGN_DELTA.md` item 112). This is the capstone security
synthesis — it doesn't re-derive evidence `docs/SECURITY_REVIEW.md`
(Phase 2), `docs/FINAL_ADVERSARIAL_REVIEW.md` (Phase 10), or
`docs/SECURITY_RELEASE_MATRIX.md` (Phase 12) already established; it
states the final position and points to where each claim is proven.
Evidence tags throughout: **FACT** / **EXTERNAL** / **INFERENCE** /
**UNKNOWN**.

## What this program actually did, in one paragraph

Thirteen phases, each reading disk state fresh rather than trusting a
prior session's memory of it (per this command's own standing rule).
Inventoried and triaged 24 areas against current evidence, not carried-over
verdicts (Phases 0–1). Re-traced the entire untrusted-input-to-signature
authorization chain by reading current source, not re-citing old audits
(Phase 2) — found that DPoP resource access has no `ath`/access-token
binding, live-demonstrated. Ran a genuine, independent third-party OIDC
client library against the live container and found the single most
severe defect of the whole program: no default configuration of a
mainstream DPoP client could authenticate at all, traced to a JOSE
algorithm-identifier deprecated by an RFC one year old (Phase 3). Found
CORS is completely absent, including on authenticated endpoints (Phase 4).
Live-reproduced the restart-idempotency bug and discovered graceful
shutdown had never existed anywhere in the codebase (Phase 5). Ran a real
backup/restore drill — destroy, restore, and prove the restored system can
both authenticate existing users and mint brand-new credentials with the
restored signer key shares — the single most thoroughly evidenced claim in
the program (Phase 6). Closed the concurrency/throughput UNKNOWN with real
multi-source-IP load up to 600 requests (Phase 7). Fixed a yanked
dependency and generated real SBOMs, closing a gap every phase before it
had only re-cited (Phase 8). Found application logging is almost entirely
absent — a real login produces zero log output (Phase 9). Attacked four of
the program's own prior claims with genuine concurrent-race conditions and
a direct database check rather than trusting an HTTP response, and found
one real new bug: registration wasn't atomic, permanently orphaning an
account on any signing failure (Phase 10). Fixed six of the accumulated
findings directly — reproduced, root-caused, regression-tested, and for
the highest-impact ones, redeployed and re-verified live — while
explicitly declining to fix two more (DPoP `ath` binding, CORS policy)
because closing them means making a trust-boundary or architecture
decision that belongs to the project's owner, not to an unattended pass
(Phase 11). Assembled everything into one gate table under a single rule
applied without exception: never round an UNKNOWN or a disclosed gap up to
PASS to reach a cleaner verdict (Phase 12).

## The security-critical findings, ranked

1. **Non-atomic registration — found and FIXED this program.** The most
   severe *bug* found: a real, live-demonstrated data-integrity defect
   (not an auth bypass) that permanently orphaned user accounts on any
   FROST ceremony failure. `docs/FINAL_ADVERSARIAL_REVIEW.md` Attack 6,
   `docs/DESIGN_DELTA.md` #112 Fix 1. Closed, regression-tested, redeployed
   and re-verified live.
2. **DPoP `ath`/`Authorization` binding — found, NOT fixed, remains the
   most severe open gap.** A live-demonstrated non-conformance with an
   RFC 9449 unconditional MUST. `docs/PROTOCOL_CONFORMANCE.md`. Not fixed
   because the correct fix requires deciding whether the access token
   becomes load-bearing for authorization — a real trust-boundary
   decision, not a mechanical patch, per this program's own explicit rule
   against unilateral security-model changes.
3. **DPoP algorithm-identifier currency — found and FIXED.** RFC 9864
   (Oct 2025) deprecates `alg: "EdDSA"`; a real, current, mainstream
   client library emits the replacement and was rejected outright. This
   was the single most concrete real-world-interoperability blocker found
   in the whole program — now closed.
4. **Restart idempotency — found, NOT fixed (out of scope for a code-fix
   phase).** The documented, default restart path breaks. Live-reproduced
   twice, including by accident during this program's own Phase 11 work —
   the bug is real enough to have bitten the audit itself.
5. **Key rotation — never proven, UNKNOWN throughout.** Documented
   procedures, never independently executed by any session in this
   program's history.
6. **Reverse proxy / TLS — never tested, UNKNOWN throughout.** Not a
   hypothetical: this is the actual topology every real deployment of
   this system will use.
7. **Application logging — found, partially fixed.** Near-total absence
   across all request-handling code; one concrete instance (FROST
   ceremony failures) fixed and live-verified, the systemic gap remains.
8. **Signer deployment-topology trust separation — found, not a code
   issue.** The reference `docker-compose.yml` doesn't demonstrate the
   trust-domain separation the 2-of-3 threshold guarantee depends on. A
   documentation/deployment-guidance gap, not a defect in the code that
   was audited.

## What survived adversarial re-attack (real evidence this held, not silence)

- Authorization-code and DPoP-`jti` atomicity — both fired through 5
  genuinely simultaneous requests; exactly one succeeded in each case.
- `claims_as_map` exhaustiveness — re-grepped from scratch, no new call
  site found, `role`-value-check logic confirmed intact.
- Graceful-shutdown absence — re-confirmed workspace-wide, not just the
  two files first checked.
- CORS absence — confirmed to extend to authenticated endpoints
  (`/v1/me`), not just public metadata.

Full detail: `docs/FINAL_ADVERSARIAL_REVIEW.md`.

## Residual risks explicitly accepted, not hidden

- Admin-credential revocation before natural 30-day expiry has no
  mechanism — previously disclosed in `docs/THREAT_MODEL.md` #14, not new
  to this program, not re-litigated here.
- The 23 duplicate dependency versions in `Cargo.lock` are structurally
  unfixable (mechanically confirmed via a full `cargo update` — count
  unchanged) and correctly policy-accepted, not silently suppressed.
- `RUSTSEC-2023-0089` (`atomic-polyfill`, unmaintained) has no available
  remediation — it is `frost-core`'s own transitive choice, documented and
  justified in `deny.toml`.
- Multi-tenancy is explicitly out of scope by design (shared-nothing
  per-tenant deployment is the answer), not an oversight.

## The decision

Per `docs/SECURITY_RELEASE_MATRIX.md` — four unresolved High-severity
items (one live-demonstrated protocol non-conformance, one live-reproduced
operability defect, two security-critical UNKNOWNs) plus the standing,
uncloseable external-audit gate. This program's own rule leaves no
discretion here: any unresolved High, any security-critical UNKNOWN = NO-GO,
never downgraded to reach a cleaner verdict.

```
PRODUCTION READY: NO
RELEASE DECISION: NO-GO
```

### Every blocker, with direct evidence

1. **DPoP `ath`/`Authorization`-header binding missing.**
   FACT, live this program: a request to `GET /v1/oidc/userinfo` with a
   correctly-keyed DPoP proof but a syntactically bogus, non-existent
   `access_token` string returned `200` with real user data
   (`docs/INTEROPERABILITY.md`, `docs/PROTOCOL_CONFORMANCE.md`). RFC 9449
   §7: "The DPoP proof MUST include the `ath` claim." Not implemented
   anywhere in the codebase (grepped, confirmed absent).
2. **Restart idempotency broken.**
   FACT, live this program, twice independently: `docker compose stop`
   then plain `docker compose up -d` (the exact command `README.md`'s own
   quickstart tells a new operator to run) leaves `broauth-server` at
   `Exited (137)`/`Created` while every other service reports success
   (`docs/DEPLOYMENT_VERIFICATION.md`). Reproduced again, unintentionally,
   during Phase 11's own rebuild of the fixed images.
3. **Key rotation procedures unproven.**
   FACT: `docs/RELEASE_TRIAGE.md` area 10 — FROST-issuer-key and
   age-identity rotation are documented manual procedures; no session in
   this program's history, or any prior program, has independently
   executed either and confirmed it works.
4. **Reverse proxy / TLS topology untested.**
   FACT: `docs/RELEASE_TRIAGE.md` area 19 — no reverse proxy has ever been
   stood up against this deployment in any session. The
   `TRUSTED_PROXY_IPS` mechanism exists and is unit-tested only.
5. **External security audit.**
   FACT: `docs/AUDIT_BRIEF.md`/`docs/AUDIT_COMMISSION.md` are
   commission-ready; the audit itself has not happened and cannot be
   closed by any internal session, by design.

### What was actually executed this program (for when these blockers close)

Real concurrent-race attacks on two atomicity claims; a real independent
third-party OIDC client library driven end-to-end against the live
container; a real destroy-and-restore backup drill proving both
authentication and new-credential-issuance survive; real multi-source-IP
load up to 600 requests; six real code fixes each redeployed and
re-verified live, not just unit-tested; a genuine adversarial pass that
found one new real bug by checking the database directly instead of
trusting an HTTP response. When the four blockers above close, the
remaining path to GO is short and already-scoped — this is not a project
starting over.

### Supported application/client types (only what was actually proven)

- **Confidential/server-side relying parties**: proven working end-to-end
  with a real, independent third-party library, once its DPoP key type is
  forced to Ed25519 (`docs/INTEROPERABILITY.md`).
- **Browser-only SPA clients on a different origin than `broauth-server`**:
  not currently functional — CORS is absent everywhere, including
  authenticated endpoints.
- **A client using DPoP's most common default key type (ES256/P-256)**:
  not currently functional at all — only OKP/Ed25519 keys are accepted.

### Deployment prerequisites (not yet met by this repository alone)

A real reverse proxy with TLS termination, configured `TRUSTED_PROXY_IPS`
and `ISSUER_URL`; a proven (not just documented) key-rotation runbook; a
resolved restart-idempotency procedure or an accepted operational
workaround; and the external security audit.
