# Security Release Matrix — Phase 12

Produced by `/engineering:deploy-checklist` Phase 12, synthesizing
`docs/CURRENT_STATUS.md` through `docs/DESIGN_DELTA.md` item 112 (Phase 11's
fixes). Per this phase's own rule: **never downgrade a finding to reach
GO.** Several classifications below are deliberately conservative —
severity is assigned on what could plausibly go wrong, not on whether a
live exploit was demonstrated for every single item.

Evidence tags throughout: **FACT** / **EXTERNAL** / **INFERENCE** /
**UNKNOWN**. Severity for unresolved items: **Critical** / **High** /
**Medium** / **Low**.

## The table

| Gate | Result | Evidence | Blocking |
|---|---|---|---|
| Security (overall) | PASS, named residual risks | `docs/SECURITY_REVIEW.md`, `docs/FINAL_ADVERSARIAL_REVIEW.md`: exhaustive claim-provenance re-check survived Phase 10's attack; authorization-code and DPoP-jti atomicity survived genuine 5-way concurrent races; the one real bug found (non-atomic registration) is fixed and live-verified (`docs/DESIGN_DELTA.md` #112). Residual: admin-credential-revocation gap (Threat Model #14, previously disclosed/accepted, not new). | No |
| Authentication | PASS | OPAQUE register/login live-verified repeatedly across every phase; no gap found. | No |
| Authorization | **PASS, corrected 2026-09-01** | `claims_as_map` exhaustiveness re-confirmed under adversarial re-attack (Phase 10). Admin-credential early-revocation gap is disclosed, accepted, not new. **New finding since this table was written, now fixed and causally live-verified**: a disabled account's stale `browser_sessions` cookie (and, independently, a code obtained in the narrow pre-disable window) could still mint a fresh authorization code / redeem a token for up to the cookie's 10-minute TTL — `BrowserSessionRepository` had no revoke method and neither `/v1/oidc/authorize`'s cookie fast-path nor `/v1/oidc/token` read `account_status`. Fixed (`revoke_all_for_user` plus `account_status` checks at both points) and proven live via a control-user causal test (a never-disabled control user's identical-shaped redemption succeeded at the same moment the disabled target's was rejected, isolating the rejection to `account_status` rather than the shared invalid_grant error shape), plus direct Postgres confirmation of `account_status`/`browser_sessions`/`sessions` state before and after. See `docs/DESIGN_DELTA.md` item 118. | No |
| Claim provenance | PASS | INTERNAL_AUDIT Tracks 1–2 (exhaustive), `docs/SECURITY_REVIEW.md`, re-survived Phase 10's re-grep. | No |
| FROST/signing (protocol) | PASS | Byzantine-signer rejection, quorum-loss fail-closed (live, twice — Phase 6 and post-fix Phase 11), signer independence at the auth layer (per-signer bearer tokens) all confirmed. | No |
| FROST/signing (deployment topology) | **PARTIAL, named** | `docs/SECURITY_INVARIANTS.md` #10: the reference `docker-compose.yml` doesn't demonstrate the trust-domain separation the 2-of-3 threshold guarantee depends on. Not a code defect — explicitly named as a deployment-guidance gap, not double-counted as an independent blocker below. | Recommendation, not a fresh blocker |
| DPoP | **PASS, corrected 2026-08-31** | `docs/PROTOCOL_CONFORMANCE.md`: `alg` identifier and `htu` host-confusion gaps fixed (`docs/DESIGN_DELTA.md` #112). **`ath`/`Authorization`-header binding (RFC 9449 §7, unconditional MUST) now implemented and live-verified** (`docs/DESIGN_DELTA.md` #114, `docs/SECURITY_INVARIANTS.md` #9a): `AuthenticatedSession` requires `Authorization: DPoP <access_token>`, looks the session up by that token's own value, and requires the proof's `ath` claim to match the exact token presented. Real HTTP proof against the redeployed live container (`tests/dpop_negative_matrix_live_docker.rs`): 13/13 negative cases (Authorization/token binding, `htm`, `htu`, `jti` replay, `iat` freshness, wrong key, wrong/never-issued token, malformed proof) correctly rejected, plus a positive control confirming the harness itself is sound. This was previously deliberately unfixed pending a genuine trust-boundary decision (whether the access token becomes load-bearing for authorization) — that decision has now been made and implemented, not decided unilaterally at design time. | No |
| OIDC/OAuth | PARTIAL | `docs/PROTOCOL_CONFORMANCE.md`/`docs/INTEROPERABILITY.md`: discovery, PKCE, code exchange, ID-token validation, JWKS all real and correct. No formal OpenID Foundation conformance suite run (explicitly out of this program's scope, disclosed, not attempted). | No (scope gap, not a defect) |
| Browser | PARTIAL | `docs/BROWSER_E2E.md`: functional flow fully proven repeatedly. CSP/X-Frame-Options/Referrer-Policy absent — no live exploit found, Medium/Low defense-in-depth gaps. CORS absent — blocks cross-origin SPA clients entirely; a missing capability, not an attack surface (absent CORS is the browser's *restrictive* default). | No (see CORS under Abuse/interop below for the architectural framing) |
| External RP | PARTIAL | `docs/INTEROPERABILITY.md`: a genuine, independent third-party library (`openid-client`) completed the full flow — but only after forcing a non-default Ed25519 DPoP key. The library's own *default* key type (ES256) is still rejected. True zero-config interop with an unmodified mainstream client remains broken. | No (functional/interop gap, not a security defect) |
| Database | PASS | Atomic authorization-code and DPoP-jti consumption survived genuine concurrent-race attacks (Phase 10). Non-atomic registration found and fixed (Phase 11). Migrations apply cleanly, repeatedly confirmed. | No |
| Docker (image hardening) | PASS | Non-root, no toolchain, no baked secrets, correct signal handling — all re-confirmed live multiple times, most recently Phase 5. Graceful shutdown fixed and live-verified (Phase 11: 15000ms/exit 137 → 275ms/exit 0). Stale `nc`-based healthcheck remains, cosmetic only. | No |
| Reproducibility (restart of an already-provisioned stack) | **PASS, fixed 2026-08-31** | ~~FAIL — unresolved, High. `docs/DEPLOYMENT_VERIFICATION.md`: live-reproduced twice this program (Phase 5, and again incidentally during Phase 11's own rebuild). A plain `docker compose up` on an already-provisioned stack — the exact command `README.md`'s own quickstart tells a new operator to run — leaves `broauth-server` never starting, with no loud top-level failure signal. A documented workaround exists, but the *default*, documented-as-primary path is broken. Out of scope for Phase 11 (a Docker/compose dependency-gate issue, not a Rust code defect) — still unresolved.~~ **Root cause found and fixed, not a Docker/compose issue after all**: `crates/broauth-server/src/bin/dkg-setup.rs` returned `Err` (exit 1) both for a genuine ceremony failure and for correctly declining to re-run an already-completed ceremony — indistinguishable to `docker-compose.yml`'s `depends_on: condition: service_completed_successfully` gate either way. Confirmed live: a deliberately unreachable-signer config also exits 1, proving the collision. Fixed: the already-initialized branch now exits 0. Live-reproduced fixed across a clean deploy plus 5 consecutive `stop`/`up -d` cycles (previously broken on the very first one), plus a full register→login→token→verify E2E against the restart-churned stack. See `docs/DESIGN_DELTA.md` item 115, `docs/DEPLOYMENT_VERIFICATION.md`'s corrected section. | No |
| Failure/recovery | PASS, one named UNKNOWN | `docs/FAILURE_RECOVERY_VERIFICATION.md`: signer failure, coordinator restart, DB restart, quorum-loss fail-closed (now with no orphaned state, post-fix) all live-verified. Postgres HA/multi-node failover: UNKNOWN, never tested — an availability/HA gap, not an authorization-boundary one, so not independently escalated to a blocker beyond what's already counted. | No |
| Backup/restore | PASS | `docs/FAILURE_RECOVERY_VERIFICATION.md`: full destroy → restore → re-verify drill, three independent proofs (session survival, `id_token` verification, brand-new post-restore registration using the restored signer key shares themselves). The strongest-evidenced gate in the whole program. | No |
| Key lifecycle | **PASS, fixed 2026-08-31** | ~~UNKNOWN — security-critical, unresolved. `docs/RELEASE_TRIAGE.md` area 10 (unchanged since Phase 1): FROST-issuer-key rotation and age-identity rotation are documented as manual procedures, but neither has ever been independently executed and confirmed working by any session in this program. A documented-but-unproven emergency key-rotation procedure is a real operational security gap, not merely a nice-to-have.~~ **Both procedures now independently executed live, against a real Docker deployment with real users and a real DKG re-ceremony.** Age-identity rotation worked exactly as documented, first attempt, no defect found. FROST-issuer-key rotation surfaced two real findings, both closed: (1) a `kid`-collision code defect (`dkg-setup.rs` hardcoded `issuer_key_version: 1`, so a real rotation changed the key material but not its `kid` - not an auth bypass, since Ed25519 verification is the real gate, but a real identifier-collision fixed via a new `ISSUER_KEY_VERSION` env var), and (2) the documented rotation procedure itself was genuinely incomplete (moving `issuer-frost.json` aside alone 409s on every signer's own re-DKG refusal - live-reproduced, then corrected in `docs/OPERATIONS.md` with the missing signer-state-clearing steps). Failure/recovery live-exercised: signer-unavailable structurally prevented by `depends_on: condition: service_healthy`, corrupt issuer/signer key state fails loudly with no silent fallback in both cases, rotated state survives repeated full-stack restarts, no private key material found in any log or `/metrics`. See `docs/DESIGN_DELTA.md` item 116. | No |
| Performance | PASS within a tested envelope | `docs/PERFORMANCE_REPORT.md`: real concurrent load (up to 600 requests, multiple endpoints), no errors, no degradation, within the tested range. Resource-constrained-container behavior UNKNOWN (an unconstrained 16-core host was used) — a capacity-planning gap, not independently escalated as a security blocker. | No |
| Observability | **PARTIAL — real, named gap** | `docs/OPERATIONS_VERIFICATION.md`: `/health` and `/metrics` genuinely correct (LazyLock scrape-order caveat independently re-proven live). Near-total absence of application-level logging outside one background task — live-confirmed (a real successful login produces zero log lines). One concrete instance fixed this program (FROST ceremony failures now log, Phase 11) but the systemic gap remains: `docs/RUNBOOK.md`'s own alerting guidance for credential-stuffing and DPoP-replay-source-identification depends on logs that still don't exist for those specific signals. | No (already reflected in the DPoP/observability-adjacent blockers above; not double-counted) |
| Proxy/TLS | **PASS, fixed 2026-08-31** | ~~UNKNOWN — security-critical, unresolved. `docs/RELEASE_TRIAGE.md` area 19 (unchanged since Phase 1): no reverse proxy has ever been stood up against this deployment. The `TRUSTED_PROXY_IPS`/`resolve_client_ip` mechanism exists and is unit-tested, but has zero integration evidence behind a real proxy. Every real deployment of this system will sit behind TLS termination — this is not a hypothetical future gap, it is the actual production topology, entirely untested.~~ A real nginx TLS-terminating reverse proxy (`docker-compose.proxy.yml`) now exists and was live-tested end to end: real external HTTPS → proxy → BroAuth, external issuer/discovery correctness, forwarded-header spoofing rejected both via direct/untrusted access and via the trusted proxy itself, hostile Host headers rejected with no information disclosed, oversized headers/body rejected safely, timeout behavior confirmed safe (real `408` observed), internal endpoints not exposed, zero credential/token leakage in logs, Secure/HttpOnly/SameSite cookies confirmed at both the wire level and via a real browser's own `document.cookie`, and key rotation's hard-cutover behavior confirmed unaffected through the proxy (no caching layer to go stale). A real defect was found and fixed along the way: the actual production login page's JS was missing the `Authorization`/`ath` header release blocker 1/item 114 added, silently breaking every real login — caught only because a real browser drove the flow, not this project's own HTTP-client test files (already individually patched at the time). Fixed, regression-tested in real headless-browser coverage, re-verified with an actual browser. Full detail: `docs/DESIGN_DELTA.md` item 117. | No |
| Abuse controls | **PASS, corrected 2026-08-31** | Item 111's PASS verdict was accurate for what it tested (single-shared-bucket exhaustion, cross-client-IP isolation) but predates a follow-on design review (`docs/RATE_LIMITING_SECURITY_MODEL.md`) that found two further gaps this row did not cover: a global-bucket cross-actor exhaustion path, and an unauthenticated account-lockout denial-of-service (any party who knew a victim's email could impose a 900s login lock or a *permanent* recovery lock using 5 free requests — the most severe finding of that review). Both are now closed (`docs/DESIGN_DELTA.md` #113): actor fairness and service protection are separate mechanisms; a proven-correct login/recovery attempt is never blocked by an automatic lock (reversing a previously-documented tradeoff in `docs/PROTOCOL_SPEC.md`, done only after explicit project-owner confirmation, not unilaterally); real integration tests include genuine concurrent attacker/victim races against the real Postgres-backed router with real OPAQUE flows, a real limiter-store-failure test, and live re-verification against the redeployed container. See `docs/RATE_LIMITING_SECURITY_MODEL.md` §7a for the full per-invariant record. Service-protection capacity numbers remain an unmeasured placeholder, unchanged status from item 111's own original disclosure — not a new gap. | No |
| Supply chain | PASS | `docs/SUPPLY_CHAIN.md`: yanked-crate fixed, real SBOM generated for all 8 crates, 23 duplicate versions mechanically confirmed structural (not fixable, correctly risk-accepted), license/source policy mechanically clean across 436 dependencies. | No |
| Reproducibility (clean deploy) | PASS | A genuinely clean `docker compose down -v && up --wait --build` succeeded repeatedly across this program (Phases 0, 5, 6, 11) — every time, no exceptions. | No |
| External security review | **PENDING — cannot be closed internally, by design** | `docs/AUDIT_BRIEF.md`/`docs/AUDIT_COMMISSION.md` exist and are commission-ready. The audit itself has not happened and cannot be simulated. | Yes, standing (not newly caused by this program) |

## Severity summary of unresolved blockers

**Correction, 2026-08-31**: blocker 1 (DPoP `ath`/`Authorization` binding)
is now fixed and live-verified — see the corrected DPoP row above and
`docs/DESIGN_DELTA.md` #114. Row kept below, struck through, for a
complete record rather than silently renumbered away.

**Correction, 2026-08-31 (later same day)**: blocker 2 (restart
idempotency) is now also fixed and live-verified — root cause was a
`dkg-setup` exit-code collision between "genuinely failed" and "correctly
declined to re-run," not a Docker/compose defect; see the corrected
Reproducibility row above and `docs/DESIGN_DELTA.md` #115. Row kept below,
struck through, same convention as blocker 1's correction.

**Correction, 2026-08-31 (later still)**: blocker 3 (key rotation) is now
also fixed and live-verified — a `kid`-collision code defect in
`dkg-setup.rs` fixed, and the documented FROST-key rotation procedure
(found genuinely incomplete, live-reproduced) corrected; age-identity
rotation worked as documented with no defect found. See the corrected Key
lifecycle row above and `docs/DESIGN_DELTA.md` #116. Row kept below,
struck through, same convention as blockers 1 and 2's corrections.

**Correction, 2026-08-31 (last of this program's sessions)**: blocker 4
(reverse proxy/TLS) is now also fixed and live-verified — a real nginx
TLS-terminating proxy stood up and tested end to end, including a real
defect found in the production login page itself (missing
`Authorization`/`ath` header, predating this session, caught only by
driving a real browser through it). See the corrected Proxy/TLS row above
and `docs/DESIGN_DELTA.md` #117. Row kept below, struck through, same
convention as every prior correction in this table.

| # | Blocker | Severity | Why it wasn't downgraded |
|---|---|---|---|
| ~~1~~ | ~~DPoP `ath`/`Authorization` binding missing~~ **FIXED 2026-08-31** | ~~High~~ | Real HTTP proof against the redeployed live container, 13/13 negative cases plus a positive control (`tests/dpop_negative_matrix_live_docker.rs`). No longer a blocker. |
| ~~2~~ | ~~Restart idempotency broken~~ **FIXED 2026-08-31** | ~~High~~ | `dkg-setup.rs`'s already-initialized branch now exits 0 instead of 1; live-reproduced fixed across a clean deploy plus 5 consecutive restart cycles, plus a full E2E auth/token run against the restart-churned stack. No longer a blocker. |
| ~~3~~ | ~~Key rotation procedures unproven~~ **FIXED 2026-08-31** | ~~High~~ | Both FROST-issuer-key and age-identity rotation independently executed live against a real deployment; the one real code defect found (`kid` collision) is fixed and regression-tested, the one real documentation defect found (incomplete rotation procedure) is corrected. No longer a blocker. |
| ~~4~~ | ~~Reverse proxy / TLS topology untested~~ **FIXED 2026-08-31** | ~~High~~ | A real nginx TLS-terminating proxy live-tested end to end: external correctness, forwarded-header spoofing rejected both directly and via the trusted proxy, hostile-input handling, cookie security confirmed at the wire and real-browser level, no internal-endpoint exposure, no log leakage, real browser OIDC flow completed. One real defect found (login page missing the `Authorization`/`ath` header) and fixed. No longer a blocker. |
| 5 | External security audit | Standing, PENDING | Cannot be closed internally by design. Not new to this program. |

## What is explicitly NOT being treated as an additional blocker, and why

- **CORS absence** — a missing capability (blocks one client architecture:
  cross-origin SPA), not an attack surface. Real and worth fixing, but not
  a security severity classification.
- **CSP/X-Frame-Options/Referrer-Policy absence** — defense-in-depth gaps,
  no live exploit found in this program's testing. Medium/Low.
- **Signer deployment-topology trust separation** — a documentation/
  deployment-guidance gap, not a code defect; already the subject of a
  named recommendation (`docs/SECURITY_REVIEW.md` §3).
- **Admin-credential early-revocation gap** — previously disclosed and
  accepted (`docs/THREAT_MODEL.md` #14), not a new finding this program
  introduced.
- **Application logging (general)** — the specific instance that mattered
  most (FROST ceremony failures) is fixed. The broader gap is real but is
  an operability/incident-response quality issue, not independently
  counted as a security blocker beyond what DPoP/proxy-TLS already cover.

**Correction, 2026-09-01**: a new finding not among this table's original
five numbered blockers — a disabled account's stale `browser_sessions`
cookie could still mint a fresh authorization code (and, independently,
a code obtained just before disable could still be redeemed at
`/v1/oidc/token` afterward) for up to the cookie's 10-minute TTL. Both
paths are now fixed and live-verified with a causal, control-user proof
(not a bare "not 200" check — see `docs/DESIGN_DELTA.md` item 118 for
why that distinction matters here, since every rejection reason at
`/v1/oidc/token` shares one identical `invalid_grant` response shape).
This does not change the Decision below: it was found, fixed, and closed
entirely within this session, before ever being counted as an open
blocker in this document.

## Decision

**Updated 2026-08-31 (last of this program's sessions)**: every internally
closeable blocker this program found is now fixed and live-verified —
DPoP `ath`/`Authorization` binding, restart idempotency, key rotation
(both FROST-issuer-key and age-identity), and reverse proxy/TLS, in that
order across one day. What remains is exactly the one line this program's
own rules always said could never be closed from inside it:

```
DECISION: NO-GO
```

**Only the standing external-audit gate (blocker 5) is open.** Per this
phase's own rule, stated at the top of this document and never bent for
any of the four blockers above: "External audit is not closable
internally — it stays its own line." This is not a gap this program failed
to close; it is the gate this whole program was always going to end at,
by design, the moment every internal finding ran out. Nothing above should
be read as "almost GO" — an external, independent security review of this
system has never happened, and no amount of further internal work changes
that fact.

This is a materially different, more conservative conclusion than this
project's own prior audit passes reached (which described a
"GO-pending-only-W" trajectory once the rate-limiter fix landed). That
earlier framing was accurate for what it tested — but it predates Phases
3, 5, and 9's own findings (DPoP interop/`ath`, restart idempotency,
observability) and Phase 1's already-standing UNKNOWNs (key rotation,
reverse proxy) being assembled into one gate table with this program's
stricter "never downgrade" rule applied uniformly. Nothing above is a
regression — every one of these gaps already existed; this phase is the
first pass that refused to let any of them round up to PASS for the sake
of a cleaner verdict.
