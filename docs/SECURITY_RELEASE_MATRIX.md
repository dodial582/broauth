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
| Security (overall) | PASS, named residual risks | `docs/SECURITY_REVIEW.md`, `docs/FINAL_ADVERSARIAL_REVIEW.md`: exhaustive claim-provenance re-check survived Phase 10's attack; authorization-code and DPoP-jti atomicity survived genuine 5-way concurrent races; the one real bug found (non-atomic registration) is fixed and live-verified (`docs/DESIGN_DELTA.md` #112). **Correction, 2026-09-02**: this row's own "admin-credential-revocation gap" residual, repeated across several of this program's reports, is wrong and was already stale when last repeated — revocation exists and is enforced on every request (`AdminSession`'s own extractor checks `AdminCredentialRevocationRepository::is_revoked`), closed well before this session per item 66. The real, narrower residual: a *sole* admin credential's stolen private key (not just its credential file) has no in-API recovery path, only direct database access — a reasonable break-glass expectation, not a missing feature. See `docs/DESIGN_DELTA.md` item 129. | No |
| Authentication | PASS | OPAQUE register/login live-verified repeatedly across every phase; no gap found. | No |
| Authorization | **PASS, corrected 2026-09-01** | `claims_as_map` exhaustiveness re-confirmed under adversarial re-attack (Phase 10). ~~Admin-credential early-revocation gap is disclosed, accepted, not new.~~ **Correction, 2026-09-02: this was wrong — see the Security (overall) row's own correction above; revocation exists and is enforced.** **New finding since this table was written, now fixed and causally live-verified**: a disabled account's stale `browser_sessions` cookie (and, independently, a code obtained in the narrow pre-disable window) could still mint a fresh authorization code / redeem a token for up to the cookie's 10-minute TTL — `BrowserSessionRepository` had no revoke method and neither `/v1/oidc/authorize`'s cookie fast-path nor `/v1/oidc/token` read `account_status`. Fixed (`revoke_all_for_user` plus `account_status` checks at both points) and proven live via a control-user causal test (a never-disabled control user's identical-shaped redemption succeeded at the same moment the disabled target's was rejected, isolating the rejection to `account_status` rather than the shared invalid_grant error shape), plus direct Postgres confirmation of `account_status`/`browser_sessions`/`sessions` state before and after. See `docs/DESIGN_DELTA.md` item 118. | No |
| Claim provenance | PASS | INTERNAL_AUDIT Tracks 1–2 (exhaustive), `docs/SECURITY_REVIEW.md`, re-survived Phase 10's re-grep. **Falsified live, 2026-09-02**: a real, valid, in-flight registration attempting to self-assert `role: "admin"` (plus a forged `admin_id`/`jkt`) at `register_finish` correctly gets the specific `reserved_claim_key` rejection — not the generic error a first, confounded attempt (nonexistent `registration_id`, rejected by an earlier, unrelated check) had initially produced and which was caught and corrected before being trusted. See `docs/DESIGN_DELTA.md` item 131. | No |
| FROST/signing (protocol) | PASS | Byzantine-signer rejection, quorum-loss fail-closed (live, twice — Phase 6 and post-fix Phase 11), signer independence at the auth layer (per-signer bearer tokens) all confirmed. | No |
| FROST/signing (deployment topology) | **PARTIAL, named** | `docs/SECURITY_INVARIANTS.md` #10: the reference `docker-compose.yml` doesn't demonstrate the trust-domain separation the 2-of-3 threshold guarantee depends on. Not a code defect — explicitly named as a deployment-guidance gap, not double-counted as an independent blocker below. | Recommendation, not a fresh blocker |
| DPoP | **PASS, corrected 2026-08-31** | `docs/PROTOCOL_CONFORMANCE.md`: `alg` identifier and `htu` host-confusion gaps fixed (`docs/DESIGN_DELTA.md` #112). **`ath`/`Authorization`-header binding (RFC 9449 §7, unconditional MUST) now implemented and live-verified** (`docs/DESIGN_DELTA.md` #114, `docs/SECURITY_INVARIANTS.md` #9a): `AuthenticatedSession` requires `Authorization: DPoP <access_token>`, looks the session up by that token's own value, and requires the proof's `ath` claim to match the exact token presented. Real HTTP proof against the redeployed live container (`tests/dpop_negative_matrix_live_docker.rs`): 13/13 negative cases (Authorization/token binding, `htm`, `htu`, `jti` replay, `iat` freshness, wrong key, wrong/never-issued token, malformed proof) correctly rejected, plus a positive control confirming the harness itself is sound. This was previously deliberately unfixed pending a genuine trust-boundary decision (whether the access token becomes load-bearing for authorization) — that decision has now been made and implemented, not decided unilaterally at design time. | No |
| OIDC/OAuth | PARTIAL | `docs/PROTOCOL_CONFORMANCE.md`/`docs/INTEROPERABILITY.md`: discovery, PKCE, code exchange, ID-token validation, JWKS all real and correct. No formal OpenID Foundation conformance suite run (explicitly out of this program's scope, disclosed, not attempted). **Extended, 2026-09-02**: a systematic section-by-section check against the actual OIDC Core 1.0 spec text (not the formal conformance suite — clearly labeled as a substitute, not a certification) confirms every REQUIRED id_token claim present and correct, PKCE `S256`-only (the historically-exploited `plain` method correctly never accepted), `at_hash` correctly never required (Authorization Code Flow only, never `id_token token`), Token Request Validation's five checks all independently source-confirmed. One real gap found: `max_age` (§3.1.2.1) is not implemented at all — grepped the source, zero handling; an RP requesting forced re-authentication after N seconds silently won't get it. See `docs/DESIGN_DELTA.md` item 130. | No (conformance/product-scope gap, not a security defect) |
| Browser | PARTIAL | `docs/BROWSER_E2E.md`: functional flow fully proven repeatedly. CSP/X-Frame-Options/Referrer-Policy absent — no live exploit found, Medium/Low defense-in-depth gaps. ~~CORS absent — blocks cross-origin SPA clients entirely; a missing capability, not an attack surface (absent CORS is the browser's *restrictive* default).~~ **FIXED 2026-09-02**: a real `tower_http::cors::CorsLayer` now covers the bearer/DPoP-authenticated API surface (`token`, `userinfo`, `revoke`, `/v1/me`, discovery, jwks, registration), configurable via `CORS_ALLOWED_ORIGINS`, safe-by-default (empty allow-list, never a wildcard). Cookie-authenticated `authorize`/`authorize/complete` deliberately stay outside it — reached only by top-level navigation, never `fetch`. 5/5 real `Router`-level integration tests (`tests/cors_tests.rs`) prove allowed-origin preflight gets matching headers, disallowed-origin preflight gets none, the empty default allows nothing, the cookie-route exclusion actually holds, and a real non-preflight request also carries the header. See `docs/DESIGN_DELTA.md` item 133. **Precise matrix, 2026-09-02**: real Chrome and real Firefox each independently completed the full flow this session (two distinct engines, neither result used to infer the other) — an earlier finding that Chrome was blocked by its own tooling-side TLS interstitial no longer holds in this environment and is corrected, not left stale. Explicitly UNKNOWN, not inferred: Safari, Edge, mobile browsers, and every OIDC/DPoP client library besides `openid-client` (verified for discovery/JWKS only, not a full flow against this exact candidate). | No |
| External RP | **PASS on the current artifact, 2026-09-04** | `docs/INTEROPERABILITY.md`: a genuine, independent third-party library (`openid-client`) completed the full flow — but only after forcing a non-default Ed25519 DPoP key. ~~The library's own *default* key type (ES256) is still rejected. True zero-config interop with an unmodified mainstream client remains broken.~~ **FIXED 2026-09-02**: `verify_dpop_proof` now accepts a genuine, real ECDSA-verified ES256 (P-256) proof alongside Ed25519 — built on `p256` 0.13.2, the raw-`R‖S` signature format and EC JWK thumbprint member set both confirmed directly against RFC 7518/RFC 7638 text, not memory. The alg-confusion-prevention property is unchanged: `alg` and `kty`/`crv` must still match together as one of exactly two known-good pairs. 7 new tests (real ES256 keypair positive path, jkt uniqueness/stability, tamper rejection, two new alg-confusion cases) plus all 10 pre-existing DPoP tests, unchanged, still pass. See `docs/DESIGN_DELTA.md` item 132. **Re-established on the CURRENT artifact 2026-09-04** (`tests/e2e-browser/rp_interop.mjs`, DESIGN_DELTA item 146): `openid-client` v6 from the public npm registry, driven only by the published discovery document, completed discovery → DCR → PKCE S256 → DPoP-bound token exchange (`token_type: "dpop"`) → **its own ID-token validation** (signature vs JWKS, iss, aud, nonce) → userinfo with a matching `sub` → refresh returning a fresh id_token, with the human leg in a real browser. The discovery gap noted below is closed: `dpop_signing_alg_values_supported: ["EdDSA","ES256"]` is now advertised and was read by the library. **Reconfirmed 2026-09-01**: a fresh `openid-client` v6.8.7 + `jose` discovery/JWKS interop check against this exact candidate found the same underlying gap from a different angle — the discovery document does not advertise `dpop_signing_alg_values_supported` at all, so a library deciding whether to *attempt* DPoP has no signal to go on either way; did not break the full flow (which builds DPoP proofs directly, not from this metadata), but is a real, disclosed completeness gap, not silently rounded to harmless. **Determined from the actual RFC 9449 text, 2026-09-02** (§5.1, §12.9): this field is OPTIONAL, registered OAuth AS Metadata (RFC 8414) with no MUST/SHALL requiring an AS to publish it and no requirement that a client check it before attempting DPoP — not conditionally required for any profile BroAuth claims (no PAR support, the one place the RFC ties DPoP metadata to a MUST). **Published anyway, 2026-09-02**: discovery now advertises `dpop_signing_alg_values_supported: ["EdDSA", "ES256"]` — not required, but now a true statement a checking client can act on. Remaining, real, narrower gap: BroAuth's own DPoP proof *creation* (the login page) is still Ed25519-only by deliberate scope — only verification of an external caller's proof gained the second algorithm. **Corrected 2026-09-09**: the advertised list was `["EdDSA","ES256"]` and omitted `Ed25519` — the RFC 9864 spelling `openid-client` actually emits and this server has always accepted — so the document understated the server. It now advertises `["EdDSA","Ed25519","ES256"]`. The same pass closed the matching gap in the *example resource servers*, which were Ed25519-only: an ES256 client authenticated against BroAuth and was then refused by the verifier file it had been told to copy. Both now accept ES256, proved live with `openid-client`'s default key (`examples/protected-api/es256-drill.mjs`: ECDSA/P-256 → 200). | No (functional/interop gap, not a security defect) |
| Database | PASS | Atomic authorization-code and DPoP-jti consumption survived genuine concurrent-race attacks (Phase 10). Non-atomic registration found and fixed (Phase 11). Migrations apply cleanly, repeatedly confirmed. | No |
| Docker (image hardening) | PASS | Non-root, no toolchain, no baked secrets, correct signal handling — all re-confirmed live multiple times, most recently Phase 5. Graceful shutdown fixed and live-verified (Phase 11: 15000ms/exit 137 → 275ms/exit 0). Stale `nc`-based healthcheck remains, cosmetic only. | No |
| Reproducibility (restart of an already-provisioned stack) | **PASS, fixed 2026-08-31** | ~~FAIL — unresolved, High. `docs/DEPLOYMENT_VERIFICATION.md`: live-reproduced twice this program (Phase 5, and again incidentally during Phase 11's own rebuild). A plain `docker compose up` on an already-provisioned stack — the exact command `README.md`'s own quickstart tells a new operator to run — leaves `broauth-server` never starting, with no loud top-level failure signal. A documented workaround exists, but the *default*, documented-as-primary path is broken. Out of scope for Phase 11 (a Docker/compose dependency-gate issue, not a Rust code defect) — still unresolved.~~ **Root cause found and fixed, not a Docker/compose issue after all**: `crates/broauth-server/src/bin/dkg-setup.rs` returned `Err` (exit 1) both for a genuine ceremony failure and for correctly declining to re-run an already-completed ceremony — indistinguishable to `docker-compose.yml`'s `depends_on: condition: service_completed_successfully` gate either way. Confirmed live: a deliberately unreachable-signer config also exits 1, proving the collision. Fixed: the already-initialized branch now exits 0. Live-reproduced fixed across a clean deploy plus 5 consecutive `stop`/`up -d` cycles (previously broken on the very first one), plus a full register→login→token→verify E2E against the restart-churned stack. See `docs/DESIGN_DELTA.md` item 115, `docs/DEPLOYMENT_VERIFICATION.md`'s corrected section. | No |
| Failure/recovery | PASS, one named UNKNOWN | `docs/FAILURE_RECOVERY_VERIFICATION.md`: signer failure, coordinator restart, DB restart, quorum-loss fail-closed (now with no orphaned state, post-fix) all live-verified. Postgres HA/multi-node failover: UNKNOWN, never tested — an availability/HA gap, not an authorization-boundary one, so not independently escalated to a blocker beyond what's already counted. | No |
| Backup/restore | PASS, RPO/RTO named | `docs/FAILURE_RECOVERY_VERIFICATION.md`: full destroy → restore → re-verify drill, three independent proofs (session survival, `id_token` verification, brand-new post-restore registration using the restored signer key shares themselves). The strongest-evidenced gate in the whole program. **RPO/RTO established, 2026-09-02**: no continuous WAL archiving/streaming-replication PITR is configured anywhere (confirmed absent, not merely undocumented) — the real RPO is however much time has elapsed since the last scheduled `pg_dump`, an operator-chosen cadence this codebase doesn't provide on its own. ~~RTO for the actual drill was not precisely stopwatched — stated as UNKNOWN-precisely rather than invented a number.~~ **RTO NOW MEASURED, 2026-09-04** (`docs/OPERABILITY_DRILLS.md`, DESIGN_DELTA item 145): four drills executed live on the frozen artifact. Data restore (destroy `pgdata` → restore 241MB/21-table dump → stack healthy) **RTO 20.88s**, 0 restore errors, dump 0.94s. Key-material restore **RTO 14.97s**, reproduced twice. Rollback to the prior image **7.20s** and roll-forward **7.15s**. Documented FROST rotation executed verbatim **14.63s** (`kid` 2→3), with a **pre-rotation refresh token still redeeming** and the pre-rotation id_token correctly ceasing to verify (hard cutover as specified). Each verified by real Ed25519 signature checks, not status codes. **RPO remains a REQUIRED FIX**: `archive_mode=off` confirmed on the running DB, no `archive_command`/`restore_command`, and no scheduled dump exists in this repository — PITR is impossible and RPO is whatever has elapsed since a manual dump. Disaster boundary now confirmed empirically rather than asserted: destroying key material without a backup permanently invalidates every credential and every issued token, **while the stack still reports healthy**. See `docs/DESIGN_DELTA.md` items 130 and 145. | No |
| Key lifecycle | **PASS, fixed 2026-08-31** | ~~UNKNOWN — security-critical, unresolved. `docs/RELEASE_TRIAGE.md` area 10 (unchanged since Phase 1): FROST-issuer-key rotation and age-identity rotation are documented as manual procedures, but neither has ever been independently executed and confirmed working by any session in this program. A documented-but-unproven emergency key-rotation procedure is a real operational security gap, not merely a nice-to-have.~~ **Both procedures now independently executed live, against a real Docker deployment with real users and a real DKG re-ceremony.** Age-identity rotation worked exactly as documented, first attempt, no defect found. FROST-issuer-key rotation surfaced two real findings, both closed: (1) a `kid`-collision code defect (`dkg-setup.rs` hardcoded `issuer_key_version: 1`, so a real rotation changed the key material but not its `kid` - not an auth bypass, since Ed25519 verification is the real gate, but a real identifier-collision fixed via a new `ISSUER_KEY_VERSION` env var), and (2) the documented rotation procedure itself was genuinely incomplete (moving `issuer-frost.json` aside alone 409s on every signer's own re-DKG refusal - live-reproduced, then corrected in `docs/OPERATIONS.md` with the missing signer-state-clearing steps). Failure/recovery live-exercised: signer-unavailable structurally prevented by `depends_on: condition: service_healthy`, corrupt issuer/signer key state fails loudly with no silent fallback in both cases, rotated state survives repeated full-stack restarts, no private key material found in any log or `/metrics`. See `docs/DESIGN_DELTA.md` item 116. | No |
| Performance | PASS within a tested envelope | `docs/PERFORMANCE_REPORT.md`: real concurrent load (up to 600 requests, multiple endpoints), no errors, no degradation, within the tested range. Resource-constrained-container behavior UNKNOWN (an unconstrained 16-core host was used) — a capacity-planning gap, not independently escalated as a security blocker. **Extended, 2026-09-02**: a real distributed-actor test (25 separate containers, each a genuine distinct network identity, not a single host's one IP) measured end-to-end p50/p95/p99/p999 latency (all single-digit-to-low-double-digit milliseconds) across every phase (registration through DPoP-protected userinfo and FROST-backed token issuance), and for the first time actually measured the previously-"unmeasured placeholder" global service-protection bucket for new-account completion: `SERVICE_EXPENSIVE_CAPACITY = 20`, refilling `~0.33/s` — 25 concurrent real registrations correctly exceeded it, 429ing exactly the actors beyond capacity, with CPU/memory/DB-connections nowhere near their own limits during the same test. See `docs/DESIGN_DELTA.md` item 129 for the full table and methodology, including two real bugs found and fixed in the load generator itself (not the server) along the way. **Extended again, 2026-09-03**: `docs/FROST_SCALE_REPORT.md` closes the one FROST-signing-throughput unknown named in the 100k-user scaling question — real actors, real 2-of-3 FROST ceremonies, both the 28 req/s floor and 56 req/s (2x headroom) target PASS clean (0% errors, p99 ~11-13ms). A stepped ramp found the real ceiling far above both, ~2000-2200 req/s, root-caused directly (not inferred) to the `broauth-server` container's default 1024 fd ulimit, not signer/ceremony capacity - `signer_latency_seconds` stayed under 5ms for 99.98% of ceremonies even during the break. A live signer-down drill at the 100k floor rate (real `docker compose stop`/`start` mid-load) showed zero impact on completion or error rate. No code defect found; not fixed, per that report's own scope. See `docs/DESIGN_DELTA.md` item 138. | No |
| Observability | **PARTIAL — real, named gap** | `docs/OPERATIONS_VERIFICATION.md`: `/health` and `/metrics` genuinely correct (LazyLock scrape-order caveat independently re-proven live). Near-total absence of application-level logging outside one background task — live-confirmed (a real successful login produces zero log lines). One concrete instance fixed this program (FROST ceremony failures now log, Phase 11) but the systemic gap remains: `docs/RUNBOOK.md`'s own alerting guidance for credential-stuffing and DPoP-replay-source-identification depends on logs that still don't exist for those specific signals. | No (already reflected in the DPoP/observability-adjacent blockers above; not double-counted) |
| Proxy/TLS | **PASS, corrected 2026-09-01** | ~~UNKNOWN — security-critical, unresolved. `docs/RELEASE_TRIAGE.md` area 19 (unchanged since Phase 1): no reverse proxy has ever been stood up against this deployment. The `TRUSTED_PROXY_IPS`/`resolve_client_ip` mechanism exists and is unit-tested, but has zero integration evidence behind a real proxy. Every real deployment of this system will sit behind TLS termination — this is not a hypothetical future gap, it is the actual production topology, entirely untested.~~ A real nginx TLS-terminating reverse proxy (`docker-compose.proxy.yml`) now exists and was live-tested end to end: real external HTTPS → proxy → BroAuth, external issuer/discovery correctness, forwarded-header spoofing rejected both via direct/untrusted access and via the trusted proxy itself, hostile Host headers rejected with no information disclosed, oversized headers/body rejected safely, timeout behavior confirmed safe (real `408` observed), internal endpoints not exposed, zero credential/token leakage in logs, Secure/HttpOnly/SameSite cookies confirmed at both the wire level and via a real browser's own `document.cookie`, and key rotation's hard-cutover behavior confirmed unaffected through the proxy (no caching layer to go stale). A real defect was found and fixed along the way: the actual production login page's JS was missing the `Authorization`/`ath` header release blocker 1/item 114 added, silently breaking every real login — caught only because a real browser drove the flow, not this project's own HTTP-client test files (already individually patched at the time). Fixed, regression-tested in real headless-browser coverage, re-verified with an actual browser. Full detail: `docs/DESIGN_DELTA.md` item 117. **Correction, 2026-09-01 (two more real defects, both closed):** (a) under sustained connection-churn bursts, nginx itself (not `broauth-server`) returned real `502`s — ephemeral-port exhaustion from opening a fresh upstream TCP connection per proxied request with no pooling; fixed via an `upstream {}` block with `keepalive`, live-reconfirmed at 0 failures across repeated bursts, with a real signer outage still correctly reported `503` (the fix does not blind genuine outages). (b) That same fix introduced a narrower regression, found during this session's own key-rotation drill: nginx caches `broauth-server`'s resolved IP once at its own startup, and Docker does not guarantee that IP survives a multi-container restart (live-reproduced) — every proxied request then `502`s until nginx is reloaded. Fixed by pinning `broauth-server`'s IP in `docker-compose.proxy.yml`, the same way nginx's own address was already pinned; red-green regression-tested, reconfirmed against a fully clean from-zero redeploy. See `docs/DESIGN_DELTA.md` items 126–127. **Correction, 2026-09-01 (adversarial gate, wording only, not a security defect):** the "real `408` observed" phrase above is not reproduced under this exact HTTPS topology on live re-test — a client that stalls with incomplete headers, or with complete headers but a stalled body, gets zero bytes back and the TCP connection closes at exactly the configured 10s (`client_header_timeout`/`client_body_timeout`), not an HTTP `408 Request Time-out` response line. The actual security-relevant property (the connection is bounded, not held open indefinitely) is confirmed and unchanged — direct-to-`broauth-server:8080` testing (bypassing nginx) confirms `broauth-server` itself has no such timeout at all and would hang indefinitely on its own, which is exactly why this project's own deployment guidance says that port must not be exposed directly in production. The original `408` observation was likely made against a different (non-TLS, or non-nginx) path and was not re-verified before being written down; corrected here rather than left stale. | No |
| Abuse controls | **PASS, corrected 2026-09-01** | Item 111's PASS verdict was accurate for what it tested (single-shared-bucket exhaustion, cross-client-IP isolation) but predates a follow-on design review (`docs/RATE_LIMITING_SECURITY_MODEL.md`) that found two further gaps this row did not cover: a global-bucket cross-actor exhaustion path, and an unauthenticated account-lockout denial-of-service (any party who knew a victim's email could impose a 900s login lock or a *permanent* recovery lock using 5 free requests — the most severe finding of that review). Both are now closed (`docs/DESIGN_DELTA.md` #113): actor fairness and service protection are separate mechanisms; a proven-correct login/recovery attempt is never blocked by an automatic lock (reversing a previously-documented tradeoff in `docs/PROTOCOL_SPEC.md`, done only after explicit project-owner confirmation, not unilaterally); real integration tests include genuine concurrent attacker/victim races against the real Postgres-backed router with real OPAQUE flows, a real limiter-store-failure test, and live re-verification against the redeployed container. See `docs/RATE_LIMITING_SECURITY_MODEL.md` §7a for the full per-invariant record. Service-protection capacity numbers remain an unmeasured placeholder, unchanged status from item 111's own original disclosure — not a new gap. **Second correction, 2026-09-01**: RL-004 (TOTP account lockout) did not actually apply RL-003's own proof-priority principle — a real, live-reproduced bug (10 wrong TOTP guesses correctly rejected, then the genuinely correct, current, unclaimed code was *also* rejected `401 totp_invalid`). Root cause: `login.rs`'s per-account `totp-account:{user_id}` counter could reject before the presented code was ever checked, unlike the already-fixed password path a few lines above it. Fixed: the code is checked first; the counter is now consulted only on the wrong-code path (monitoring signal, not an enforced gate). Named, disclosed tradeoff: a distributed multi-IP attacker who already has the account's password is no longer additionally throttled by this per-account counter specifically beyond per-IP `login_tier` limits. Red-green regression-tested (`totp_tests.rs::totp_lockout_never_blocks_a_correct_code`); `cargo test --workspace` 154 passed at the time, 0 failed. See `docs/DESIGN_DELTA.md` #125. | No |
| Malformed-input handling | **PASS, fixed 2026-09-01** | Real bug, not hypothetical: a malformed (wrong-length) OPAQUE protocol message at `login_start`, `register_start`, or `register_finish` hit `opaque-ke`'s `ProtocolError::LibraryError(InternalError::SizeError)` — not the `SerializationError` variant `error.rs` already mapped to `400` — and fell through to a `500`. A `500` on attacker-controlled input is its own minor defect class (a generic crash/error-oracle signal, though not itself an authentication bypass). Fixed with explicit request-boundary length checks (`LOGIN_CREDENTIAL_REQUEST_LEN`, `REGISTER_REQUEST_LEN`, `REGISTER_UPLOAD_LEN`, each empirically derived from a real local OPAQUE round trip) returning `400 MalformedRequest` before ever calling into `opaque-ke`. Regression tests for all three endpoints, red-green verified. `recovery.rs`'s equivalent path was checked and found not affected (already returned `400` correctly). See `docs/DESIGN_DELTA.md` #119–121. | No |
| Supply chain | PASS | `docs/SUPPLY_CHAIN.md`: yanked-crate fixed, real SBOM generated for all 8 crates, 23 duplicate versions mechanically confirmed structural (not fixable, correctly risk-accepted), license/source policy mechanically clean across 436 dependencies. **CI-parity gap named and closed locally, 2026-09-02**: this exact candidate had never actually run through this repository's own CI (local `main` 5 commits ahead of `origin/main`, not pushed). Ran the equivalent locally: all 11 fuzz targets CI names, 60s each, ~68M total executions, zero crashes; every remaining `#[ignore]`d test (`byzantine_signer_tests`, `e2e_real_processes`, `proxy_tls_live_docker`) passed fresh; `broauth-web`'s real headless-Chrome `wasm-pack test` suite passed 4/4. See `docs/DESIGN_DELTA.md` item 131. | No |
| Reproducibility (clean deploy) | PASS | A genuinely clean `docker compose down -v && up --wait --build` succeeded repeatedly across this program (Phases 0, 5, 6, 11) — every time, no exceptions. | No |
| Privacy / data retention | **PARTIAL, gap named 2026-09-02** | Live-confirmed: `DELETE /v1/me` and admin `disable_user` are both soft-disable (`account_status`, session revocation), never real data erasure — the row and real email address persist. No data-retention or erasure policy exists anywhere in this repository's docs. Product-scope decision for whoever operates this under a real jurisdiction's requirements (GDPR/CCPA), not silently implemented or silently left undocumented. See `docs/DESIGN_DELTA.md` item 130. | No (product-scope, not a code defect) |
| Certificates / time sync | PARTIAL, facts established | Dev self-signed cert validity window confirmed (`Aug 31 2026 → Sep 30 2026`) — must be replaced by a real CA-issued cert with automated renewal in production, not carried forward. Single-host container clocks trivially agree (shared kernel clock, not evidence of real NTP correctness). Multi-host production deployments have a genuine, now-explicit NTP/chrony requirement, since DPoP `iat` freshness and JWT `iat`/`exp` validation both depend on synchronized clocks. See `docs/DESIGN_DELTA.md` item 130. | No (operational prerequisite, not a code defect) |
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

- ~~**CORS absence** — a missing capability (blocks one client architecture:
  cross-origin SPA), not an attack surface. Real and worth fixing, but not
  a security severity classification.~~ **FIXED 2026-09-02**: see the
  Browser row above and `docs/DESIGN_DELTA.md` item 133 — no longer
  applicable, this bullet is kept only for the record of what was
  previously accepted.
- **CSP/X-Frame-Options/Referrer-Policy absence** — defense-in-depth gaps,
  no live exploit found in this program's testing. Medium/Low.
- **Signer deployment-topology trust separation** — a documentation/
  deployment-guidance gap, not a code defect; already the subject of a
  named recommendation (`docs/SECURITY_REVIEW.md` §3).
- ~~**Admin-credential early-revocation gap** — previously disclosed and
  accepted (`docs/THREAT_MODEL.md` #14), not a new finding this program
  introduced.~~ **Corrected 2026-09-02**: this bullet itself was wrong —
  revocation exists and is enforced on every request (item 66, re-confirmed
  by direct source read in `docs/DESIGN_DELTA.md` item 129). The real,
  narrower residual is a *sole* credential's stolen private key having no
  in-API recovery path (database access required) — a break-glass
  expectation, not a missing feature.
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

**Updated 2026-09-01 (adversarial production-readiness gate)**: candidate
`8ed064aad0309be2a3c7d214edfcedb1d94b9d09`. Beyond the four blockers closed
2026-08-31 (below), this session's own final adversarial pass found and
fixed three further real defects (malformed-OPAQUE-input `500`s, TOTP
lockout blocking a correct code, nginx's post-connection-churn-fix IP
staleness — items 119–121, 125, 126–127), then independently
re-verified, live, against a genuinely clean from-zero redeploy of this
exact candidate: a real Chrome browser completing the full OIDC flow
(register → login → PKCE → token → id_token verified against live JWKS →
userinfo → logout, with the token confirmed dead afterward) — superseding
an earlier finding in this same program that Chrome could not be
automated past its own TLS interstitial in this environment; a real
Firefox browser completing the same flow independently; PKCE-verifier and
redirect-URI enforcement rejecting real forged attempts; the
account-disable enforcement checks in `authorize.rs`/`token.rs` rejecting
a disabled account's stale session and pre-disable code, isolated from
the admin-API/session-revocation layer via direct database manipulation
(the full admin-API path itself remains unverified against this *exact*
fresh deployment — minting a fresh admin credential for it was correctly
blocked by the auto-mode secret-handling classifier, not circumvented);
Postgres and FROST-signer-quorum loss each failing closed with a safe,
generic error and recovering cleanly once restored (the quorum test
required discarding an initial confounded reading — code issuance alone
needs no signing, only `id_token` minting does — per this program's own
"discard the hypothesis, investigate" rule); hostile Host headers,
oversized headers/bodies, and internal-endpoint exposure all re-confirmed
safe. What remains is exactly the one line this program's own rules
always said could never be closed from inside it:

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

**Updated 2026-09-02 (adversarial re-verification of item 134/refresh
tokens).** Same-day feature (`docs/DESIGN_DELTA.md` item 134) was
re-examined harder than its own original verification pass, specifically
because a feature's own tests passing is not the same claim as the
feature surviving adversarial pressure. Found and fixed one real defect:
concurrent refreshes of the same persisted DPoP key could return a raw
`500` instead of a token (`revoke_by_dpop_jkt` + `create` as two
statements, not one) — live-reproduced (11/15 truly-concurrent refreshes
`500`'d against the real deployment before the fix), fixed with a
transaction-scoped `pg_advisory_xact_lock` per key, red→green regression
test added, then re-verified live at 15/15 `200` against a freshly
rebuilt deployment image. Full detail: `docs/DESIGN_DELTA.md` item 135.
This does not reopen or add to the five numbered blockers above — it is a
robustness defect in a same-day feature, not a new authorization-boundary
or authentication gap — and does not change the decision below.
Everything else probed in this pass (ES256/EdDSA parity, the
one-active-session invariant proved from raw DB state, an extended
refresh-grant matrix including expired/revoked/disabled/deleted/
post-logout/post-recovery/post-restart rows, and a real Chrome browser
again completing the full flow with no TLS-interstitial issue in this
environment) held up exactly as item 134 originally claimed.

**Updated 2026-09-02, final closure pass, frozen artifact
`b76848c9bdf867998ca8535817a39503bd238e81` /
`sha256:5d7aac39991568dd5300ac2135c79579a3390faed27f77780f95cbd44f8e09fd`
(`--no-cache` rebuild, no reused layers).** The fix above was committed
and pushed after independent review of the four correctness properties a
transaction-scoped advisory lock depends on (tx-scoped not session-scoped,
per-key not global, no signer call held under the lock, revoke-then-insert
order preserved) — all four held on inspection of the actual diff, not
assumed. This pass then re-verified everything fresh against the rebuilt
image with no code changes (none needed — zero new defects reproduced):
DPoP algorithm parity checked separately at discovery, the token endpoint,
and the resource endpoint (no split; historical EdDSA-only claim is
already correctly superseded in-place, nothing stale found to remove);
the concurrency invariant split into same-key/cross-key/global-policy and
each proved independently (one real account confirmed to hold 3
simultaneously active sessions across 3 distinct keys — there is no
global one-session-per-account policy anywhere in this codebase); a real
live issuer-key rotation (`ISSUER_KEY_VERSION` 1→2, full documented
procedure, not simulated) executed against a pre-existing refresh token,
which continued to redeem correctly post-rotation with its freshly-minted
`id_token` carrying the new `kid`; the full refresh-grant matrix re-run
against the frozen image with DB state checked at every row. One
carry-forward, stated explicitly rather than silently reused: Chrome's
browser-flow success is item 135's same-session evidence, not
re-observed this pass — the `claude-in-chrome` extension disconnected
and did not reconnect on retry. The exercised code paths are unmodified
by this session's only change, so regression is unlikely, but this is
recorded as UNKNOWN-for-this-exact-build, not rounded up to PASS.
`cargo audit` run for the first time this program and found clean (one
pre-existing, already-`deny.toml`-allowed unmaintained-crate advisory,
not new). Decision unchanged.
