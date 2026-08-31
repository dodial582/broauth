# Production Readiness Triage — Phase 1

Read-only triage pass. No code was changed. Evidence rules: **FACT** (demonstrated
from code/test/runtime output actually run or read this session), **EXTERNAL**
(cited spec, fetched not recalled), **INFERENCE** (reasoned, labelled),
**UNKNOWN** (insufficient evidence — left as such), **NOT-IN-SCOPE** (a product
decision, not a defect). No UNKNOWN/NOT-IN-SCOPE was converted to PASS.

**Session facts this table leans on** (all run live this session, not recalled):
`docker compose up --wait --build` on the existing checkout; `cargo test
--workspace` → **115 passed, 0 failed, 6 ignored**; `cargo clippy --workspace
--all-targets -- -D warnings` clean; `cargo fmt --check` clean; `cargo deny
check` clean (one individually-justified suppression, RUSTSEC-2023-0089); live
`GET /health` → `200 {"status":"healthy"}`; live `/metrics`,
`/.well-known/openid-configuration`, `/.well-known/jwks.json` all real and
correct. Six additional suites normally excluded from routine `cargo test
--workspace` were run explicitly and all passed: `byzantine_signer_tests` (2),
`mid_ceremony_failure_tests` (1), `e2e_real_processes` (1),
`dpop_negative_matrix_live_docker` (1, 7/7 negative cases correctly 401),
`full_oidc_e2e_live_docker` (1, full 8-step authorize→token→userinfo flow with
independent JWKS signature verification). **121 tests total, 0 failures.**

| Area | Status | Evidence |
|---|---|---|
| A. Protocol correctness (OAuth/OIDC core) | PASS-WITH-EVIDENCE | FACT: live-ran `full_oidc_e2e_live_docker` against the actual running container — dynamic client registration → `/authorize` → OPAQUE login → code → `/token` (PKCE S256, DPoP-bound) → id_token independently verified against live JWKS → `/userinfo`, all real `200`s. `oidc_tests.rs` (11 tests) in the 115-passed set. |
| B. OIDC/OAuth interoperability | PARTIAL | FACT (self-disclosed in README): not strict-conformant — `EdDSA`-only ID-token signing by default (RS256 optional, closed as B4), `token_type: "DPoP"` not `"Bearer"`, no `ath`/`dpop_jkt` binding (deliberate, PKCE covers the latter). UNKNOWN: no run against a real third-party OIDC client library (e.g. Passport, next-auth, Spring Security) or the official OIDC conformance suite — only this project's own Rust test client was exercised. |
| C. Real external web-app integration (full code flow) | PASS-WITH-EVIDENCE | FACT: same live run as A, against the real containerized deployment, not the in-process test router. Caveat: the "relying party" is this project's own Rust test client, not an off-the-shelf third-party OIDC library — see B. |
| D. Browser E2E (real containerized stack) | PARTIAL | INFERENCE/documented: a real browser (Claude-in-Chrome) registering+logging in against the containerized login page is recorded as done and verified in a *prior* session (`docs/DESIGN_DELTA.md` item 110) — not re-run by me; live-Chrome flows are explicitly reserved for Phase 2 per this task's own scoping. FACT: the WASM client has real automated headless-Chrome coverage in CI (`wasm-pack test --headless --chrome`), but that covers only the WASM API surface, not the full login-page UX. |
| E. Authentication security | PASS-WITH-EVIDENCE | FACT: OPAQUE register/login live-verified (run C); TOTP (`totp_tests.rs`) and recovery-with-DB-fault-injection (`failure_tests.rs`, run live) both pass; a real admin-privilege-escalation bug was found and fixed with 6 regression tests, all passing. NOT-IN-SCOPE (self-disclosed, not a gap): real-time phishing-relay resistance. |
| F. Authorization security | PASS-WITH-EVIDENCE, one named residual gap | FACT: reserved-claims allowlist (`role`/`admin_id`/`jkt`) spot-checked against current code at the real call sites; `claims_authorization_tests.rs` + `coordinator_authz_adversarial_tests.rs` both in the 115-passed set. Named, disclosed, unfixed gap (Threat Model #14): no revocation mechanism for a leaked admin credential before its 30-day natural expiry. |
| G. Claim provenance | PASS-WITH-EVIDENCE | FACT: `docs/AUDIT_BRIEF.md`'s call-site enumeration spot-checked directly against current source (`routes/register.rs`, `routes/recovery.rs`) — accurate, only minor line-number drift. ID-token claim set confirmed fixed/non-attacker-extensible. Self-disclosed limit: a *discipline* current call sites follow, not type-system-enforced against a future one. |
| H. DPoP HTTP enforcement (live resource-server boundary) | PASS-WITH-EVIDENCE | FACT: live-ran `dpop_negative_matrix_live_docker` against the real container — wrong_htm, wrong_htu, wrong_key, replayed_jti, stale_iat, malformed_truncated, token_key_mismatch: **all 7 correctly 401**. |
| I. FROST/signer security | PASS-WITH-EVIDENCE | FACT: live-ran `byzantine_signer_tests` (malformed share rejected; well-formed-but-wrong-key share rejected with named culprit identifier) and `e2e_real_processes` (genuinely separate OS processes, real DKG, independently verified against the real group key) — both pass. |
| J. Key lifecycle & rotation | PARTIAL | FACT: both FROST-issuer-key rotation and age-identity rotation are documented as explicit, detailed, *manual* maintenance-window procedures (`DEPLOYMENT.md` §5/6, `OPERATIONS.md`). UNKNOWN: no evidence either procedure has actually been executed and confirmed working (unlike L below, which explicitly claims this). |
| K. Recovery | PASS-WITH-EVIDENCE | FACT: `recovery_tests.rs` in the 115-passed set; live-ran two `failure_tests.rs` cases — DB fault mid-recovery leaves the secret unconsumed with no partial state, and TOTP is correctly cleared and re-enrollable after a recovery redemption. Honest, disclosed tradeoff, not a bug: losing the recovery secret is permanent lockout by design. |
| L. Backup/restore (real drill) | PASS-WITH-EVIDENCE | FACT (documented, not independently re-run by me): `OPERATIONS.md` records a specific, real drill — `docker compose down -v` + volume restore + a named workaround — with concrete captured output (byte-identical JWKS public key pre/post-restore, a real registration succeeding against the restored topology). Corroborating FACT from this session: I independently reproduced the exact same underlying failure mechanism live (dkg-setup's refusal-to-overwrite blocking `broauth-server`'s startup) while just bringing the stack up normally — matches the doc's account precisely. I did not personally re-run the full restore drill this session. |
| M. HA / failure testing | PARTIAL | FACT: live-ran and passed real failure injection for the cases that exist — signer unreachable during ceremony (automatic failover), a signer dying *mid*-ceremony between round1/round2 (fails cleanly, no corrupted state — no failover mid-ceremony, a disclosed narrower open gap), and a DB fault during recovery. UNKNOWN: Postgres HA/failover itself, multi-instance `broauth-server` under real concurrent load, network-partition scenarios beyond signer reachability — none tested. |
| N. Database / migrations / rolling upgrade | PARTIAL | FACT: 19 migrations, applied automatically on every boot, did apply successfully this session. **Real gap found live, not hypothetical**: a plain `docker compose up` restart of this already-provisioned stack does **not** bring `broauth-server` back up — `dkg-setup`'s idempotency refusal (exit 1) blocks its `service_completed_successfully` dependency gate. Documented, with a verified workaround (`docker compose up -d --no-deps broauth-server`), but I hit it myself doing the most ordinary possible operation. UNKNOWN: no evidence of an actual zero-downtime rolling-upgrade drill across multiple coordinator instances. |
| O. Docker/runtime image hardening | PARTIAL | FACT (read, not runtime-inspected — deep image forensics explicitly deferred to Phase 2): fixed non-root UID 10001 across all three images, minimal `debian-slim` base, `--locked` release builds, real multi-stage separation (no toolchain in the runtime layer), secrets dir correctly `chown`'d, exec-form `ENTRYPOINT`. **Real, concrete stale defect found**: `docker/broauth-server.Dockerfile`'s own comments and its `HEALTHCHECK` (a bare `nc -z` TCP check) still say "there is no `/health` route in this codebase" — false since release blocker B2 added the real, richer `/health` endpoint I confirmed live; the image's `HEALTHCHECK` was never updated to use it. |
| P. Supply chain (advisories, SBOM) | PARTIAL | FACT: `cargo deny check` clean; one advisory (RUSTSEC-2023-0089) individually justified and documented in `deny.toml`, not silently suppressed. **Real gap**: no SBOM generation tooling anywhere in the repo or CI (grepped for cyclonedx/SBOM — zero hits), despite this being named explicitly in this area's own scope. |
| Q. Performance / load (measured p50/p95/p99) | UNKNOWN | No benchmarking was run — explicitly reserved for Phase 2 per this task's own scoping. FACT: a `signer_latency_seconds` histogram is already wired into `/metrics` for exactly this purpose, but no numbers have actually been captured/reported anywhere in this repo. |
| R. Observability | PASS-WITH-EVIDENCE | FACT: live-confirmed real `/health` (component-level detail) and real `/metrics` (genuine Prometheus counters/histograms/gauges tied to real business logic, confirmed via curl). `RUNBOOK.md` gives a complete metric→meaning→operator-action table sourced from the actual handler code. `observability_tests.rs` (3) in the 115-passed set. |
| S. Reverse proxy / TLS / real issuer URL | PARTIAL | FACT: `DEPLOYMENT.md` gives correct, specific guidance (`ISSUER_URL`/`BIND_ADDR` must be overridden, gated by pre-launch checklist items 5/6). **Gap**: no concrete reverse-proxy config example (nginx/Caddy/Traefik) anywhere in the repo; everything exercised live this session was plain HTTP on `localhost:8080` directly — no TLS termination or real reverse-proxy topology was actually tested. |
| T. Abuse / rate limiting | PASS-WITH-EVIDENCE | UPDATED: the Phase-2 audit downgraded this to BROKEN after live-reproducing a real cross-user DoS — the bucket was keyed on `"{tier}:{matched_path}"` alone, no client dimension, so one anonymous attacker's 5 garbage requests to `/v1/auth/login/start` got an unrelated well-formed request from a different caller rejected with 429. FACT: fixed (`docs/DESIGN_DELTA.md` item 111) — buckets now also keyed per-client-IP (via `ConnectInfo`, spoofing-resistant `X-Forwarded-For` handling gated on a trusted-proxy allowlist) plus a separate global emergency ceiling; regression test `a_different_client_ip_is_not_rate_limited_by_another_clients_traffic` plus 8 more new tests, all passing; live-reproduced the original exploit against the rebuilt container and confirmed a genuinely different-IP caller (a separate Docker container) now succeeds right after the attacker's own budget is exhausted, while the attacker itself is still correctly limited. Multi-instance-correctness (`cross_instance_tests.rs`) and the three named tiers/Prometheus counter from the original evidence still hold, re-verified. |
| U. Multi-tenancy / isolation | NOT-IN-SCOPE | FACT: zero mentions of "tenant" anywhere in code or docs (grepped). Single-tenant-per-deployment by construction — a consistent, stated design scope, not an oversight. |
| V. Developer UX / integration docs / SDK need | PARTIAL | FACT: operator-facing docs (deployment/operations/runbook) are exceptionally thorough. **Real, self-disclosed gap**: no general-purpose client SDK exists — only `broauth-cli` (an internal test harness, explicitly described as such) and `broauth-web` (a WASM module covering only the OPAQUE exchange). **Real gap found this session**: several early-stage planning docs (`SYSTEM_ARCHITECTURE.md`, `SECURITY_REVIEW_CHECKLIST.md` confirmed directly; likely also `ARCHITECTURE_DECISION.md`/`DATABASE_SCHEMA.md`/`API_DESIGN.md`/`PROTOCOL_SPEC.md`/`NEXT_PHASE_PLAN.md`, not individually re-checked this pass) describe a materially earlier, more limited design than what's actually built, with no in-document marker flagging them as historical — e.g. `SECURITY_REVIEW_CHECKLIST.md` still calls the admin mechanism "not-yet-designed" though it shipped and had a real, fixed vulnerability. A reader landing on the wrong doc first gets a wrong picture of the system. |
| W. External audit (B5) | UNKNOWN / PENDING | FACT, exactly as the project's own docs state: audit-readiness materials are excellent — `AUDIT_BRIEF.md`'s grep-verified call-site enumeration was spot-checked by me against current code and found accurate; `AUDIT_COMMISSION.md` is genuinely commission-ready. The external audit itself has not happened. This cannot be closed by any code change or internal review, by design — stays PENDING. |

## Notable items for Phase 2 consideration (not fixed — Phase 1 is read-only)

1. **N/O — restart gotcha**: `docker compose up` alone cannot restart an
   already-provisioned stack; only `docker compose up -d --no-deps
   broauth-server` works. Documented for the disaster-recovery case in
   `OPERATIONS.md`, but not surfaced as general restart guidance, and the
   plain command is what `docker-compose.yml`'s own top-of-file quickstart
   comment and `README.md` both tell a new operator to run.
2. **O — stale Dockerfile healthcheck**: `docker/broauth-server.Dockerfile`
   healthcheck and its comments predate the real `/health` endpoint (B2) and
   should be updated to use it instead of a bare TCP check.
3. **P — no SBOM tooling.**
4. **S — no reverse-proxy example** for the one piece of real infrastructure
   every production deployment will need in front of this.
5. **V — doc staleness**: early planning docs should get an explicit
   "historical / superseded by X" marker, or be moved out of the way of a new
   reader's default path.

## Release gate (per this project's own prior gate, re-stated, not re-derived)

```
B1 Docker/Deployment: CLOSED (re-confirmed live this session, modulo item 1 above)
B2 Observability:     CLOSED (re-confirmed live this session)
B3 Failure tests:     CLOSED (re-confirmed live this session)
B4 OIDC RS256:        CLOSED (not independently re-verified this session — rs256_tests.rs passed as part of the 115, not separately re-run against a live container)
B5 External audit:    PENDING EXTERNAL AUDIT (unchanged — cannot close internally)
GATE: NOT READY — pending external audit
```

**Phase 1 complete. Awaiting direction on which PARTIAL/UNKNOWN areas above are
worth closing before Phase 2 fix work begins.**
