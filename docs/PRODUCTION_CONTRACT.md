# BroAuth Production Contract

**Phase 0 of the current productionization/release program.** This is the
single authoritative reference every later phase of that program audits
against. It does not itself re-verify anything live — no code was changed,
no docker command was run, no browser was driven, to produce this document.
Per the program's own operating rule ("use prior evidence as historical
input, never as proof for the current artifact"), every claim below is
tagged with exactly how it is known:

- **FACT** — verified directly, this phase, by reading current code/config/git state.
- **LIVE EVIDENCE** — from an actual prior live test run against a real deployment; the source report is cited. Not re-run this phase.
- **TEST EVIDENCE** — from `cargo test`/CI, cited.
- **INFERENCE** — reasoned from the above, not itself measured; the basis is stated.
- **UNKNOWN** — not established by anything this phase could find. Never rounded up.

An untagged claim below is a defect in this document.

---

## 0. Where this stands relative to prior work

This repository already carries an extensive prior 13-phase
`/engineering:deploy-checklist` program (`docs/CURRENT_STATUS.md` through
`docs/SECURITY_RELEASE_MATRIX.md`, git history `7438636`..`b76848c`,
2026-08-30 through 2026-09-02) plus a same-day FROST capacity study
(`docs/FROST_SCALE_REPORT.md`, 2026-09-03). That program's own closing
line is `DECISION: NO-GO — audit + no new blocker`. **This document treats
that entire body of work as historical input only.** It is the richest
available source for building this contract, but per this program's
explicit instruction, nothing in it is treated as proof that the *current*
artifact is correct — later phases of this program re-derive PASS/FAIL
against current disk/runtime state themselves.

**FACT, this phase**: `git rev-parse HEAD` = `b76848c9bdf867998ca8535817a39503bd238e81`.
`git status --short` shows the working tree is **not clean**:

```
 M crates/broauth-web/static/index.html
 M docs/DESIGN_DELTA.md
 M docs/SECURITY_RELEASE_MATRIX.md
?? crates/broauth-server/tests/frost_scale_load_gen.rs
?? docs/FROST_SCALE_REPORT.md
?? docs/superpowers/
```

**This matters and is flagged explicitly, not glossed over.** The
prior program's own final closure pass (`docs/SECURITY_RELEASE_MATRIX.md`,
"final closure pass") froze and tested artifact `b76848c` /
`sha256:5d7aac39991568dd5300ac2135c79579a3390faed27f77780f95cbd44f8e09fd`
— that image digest matches current `HEAD`. But the working tree right now
also contains an uncommitted change to the actual login page
(`crates/broauth-web/static/index.html`, from an earlier, different
uncommitted session — the deploy-checklist program's TOTP-related work,
not yet reconciled into `DESIGN_DELTA.md`) that **predates and is
independent of** the FROST-report-related uncommitted files. **"The exact
final artifact" is therefore currently ambiguous**: committed `HEAD` (fully
tested, per the matrix above) vs. the actual working tree (which differs
from `HEAD` in a way that has never itself been through that matrix). Any
later phase of this program that builds/deploys/measures must state which
of these two it targets, and a container built from a dirty working tree
is not the same artifact the release-matrix PASS rows above describe.
`docs/superpowers/` is also untracked and unexplained — not part of this
project's own naming convention, not investigated further (out of this
phase's scope; flagged for whoever reconciles the working tree).

`docs/FROST_SCALE_REPORT.md` itself further complicates artifact identity:
its measurements ran against a **temporarily rate-limit-bypassed** image
(digest `sha256:ede0c08...`), separate from the shipped-config image
(`sha256:6cfc7e3...`) left running afterward. Neither of those two digests
is the release-matrix-tested `sha256:5d7aac3...` digest, either — that
build predates this session. **No single container image currently
running or on disk has been through both the full security release matrix
and the FROST throughput test.** This is a real gap for the release
verification phase to close, not a contradiction to paper over.

---

## 1. Feature support matrix

Derived from `crates/broauth-server/src/routes/mod.rs` (route table read
in full, this phase — FACT) cross-checked against the release matrix and
`docs/DESIGN_DELTA.md` for status/residuals. "Required" below means
required for BroAuth to function as the OIDC/OAuth identity provider it
claims to be — not a judgment about product priority.

| Capability | Routes | Status | Tag | Note |
|---|---|---|---|---|
| OPAQUE registration | `POST /v1/auth/register/{start,finish}` | SUPPORTED, REQUIRED | FACT | `routes/mod.rs:47,65` |
| OPAQUE login | `POST /v1/auth/login/{start,finish}` | SUPPORTED, REQUIRED | FACT | `routes/mod.rs:48-49` |
| TOTP enrollment | `POST /v1/auth/totp/{enroll,confirm}` | SUPPORTED, OPTIONAL (opt-in 2FA) | FACT | `routes/mod.rs:51-52` |
| TOTP login enforcement | (inside `login_finish`) | SUPPORTED, REQUIRED once enrolled | LIVE EVIDENCE | matrix "Abuse controls" row; unconditional check, no bypass path found |
| Account recovery | `POST /v1/auth/recovery/{register,redeem}` | SUPPORTED, REQUIRED (only reset path — no separate "forgot password") | FACT + threat-model #13 | `routes/mod.rs:50,66` |
| OIDC discovery | `GET /.well-known/openid-configuration` | SUPPORTED, REQUIRED | FACT | `routes/mod.rs:126` |
| JWKS | `GET /.well-known/jwks.json` | SUPPORTED, REQUIRED | FACT | `routes/mod.rs:127` |
| Authorization endpoint + PKCE | `GET /v1/oidc/authorize`, `POST .../complete` | SUPPORTED, REQUIRED, S256-only | FACT + LIVE EVIDENCE (matrix OIDC/OAuth row) | `routes/mod.rs:103,107ish` |
| Token grant: authorization_code | `POST /v1/oidc/token` | SUPPORTED, REQUIRED | LIVE EVIDENCE | matrix OIDC/OAuth row |
| Token grant: refresh_token | `POST /v1/oidc/token` | SUPPORTED, REQUIRED | LIVE EVIDENCE | added 2026-09-02 (item 134), concurrency-hardened item 135, throughput-tested `FROST_SCALE_REPORT.md` |
| Token revocation | `POST /v1/token/revoke` | SUPPORTED, REQUIRED | FACT | `routes/mod.rs:123`; matrix note: only revokes the presented session, does **not** touch `refresh_tokens` — intentional, not a bug, per prior session notes |
| UserInfo | `GET /v1/oidc/userinfo` | SUPPORTED, REQUIRED | FACT | `routes/mod.rs:129` |
| Dynamic client registration | `POST /v1/oidc/register` | SUPPORTED, OPTIONAL (an OIDC extension, not core) | FACT | `routes/mod.rs:130` |
| DPoP proof verification | ES256 + EdDSA | SUPPORTED, REQUIRED | LIVE EVIDENCE | item 132; both alg families independently re-verified |
| DPoP proof creation (login page) | Ed25519 only | **PARTIAL** | FACT | `crates/broauth-web/src/lib.rs:54` — the WASM client only ever generates Ed25519 keys; ES256 support exists only for verifying externally-generated proofs (external RPs), not this project's own first-party page |
| Admin: list users / audit log | `GET /v1/admin/{users,audit-log}` | SUPPORTED, REQUIRED for operators | FACT | `routes/mod.rs:71,76` |
| Admin: disable account | `POST /v1/admin/users/{id}/disable` | SUPPORTED, REQUIRED | FACT + LIVE EVIDENCE | `routes/mod.rs:73-75`; item 118 closed a bypass via stale cookies |
| Admin: hard/permanent delete | — | **UNSUPPORTED** | FACT | grepped the whole server crate for `delete_user`/`hard_delete`/`purge_user`/`erase` — zero matches. `DELETE /v1/me` and admin disable are both soft-disable only (`account_status` flip); the row and real email persist indefinitely |
| Admin credential revocation | `POST /v1/admin/credentials/{id}/revoke` | SUPPORTED, REQUIRED | FACT | `routes/mod.rs:78-81`; item 66 |
| Multi-device sessions | (no admin route — inherent session model) | SUPPORTED | LIVE EVIDENCE | matrix 2026-09-02 closure: one real account held 3 simultaneous sessions across 3 distinct DPoP keys; no global one-session-per-account policy exists anywhere in the code |
| FROST issuer-key rotation | `bin/dkg-setup.rs` + documented procedure | SUPPORTED, manual runbook only | LIVE EVIDENCE | item 116 (fixed a `kid`-collision defect), re-executed live item 138's predecessor session (`ISSUER_KEY_VERSION` 1→2) | 
| age-identity rotation | documented procedure | SUPPORTED, manual runbook only | LIVE EVIDENCE | item 116, no defect found |
| CORS | `tower_http::cors::CorsLayer` on the bearer/DPoP API group only | SUPPORTED, safe-by-default (empty allow-list) | TEST EVIDENCE | item 133, 5/5 real router-level tests |
| Reverse-proxy/TLS reference deployment | `docker-compose.proxy.yml` (nginx) | SUPPORTED, single-host only | LIVE EVIDENCE | item 117, 126-127 |
| Multi-host signer deployment | — | **UNKNOWN, not proven** | UNKNOWN | `docs/FROST_SCALE_REPORT.md` §6: every signer, coordinator, and load generator in every test to date ran on one physical host over the docker bridge — near-zero network jitter. `docs/SECURITY_INVARIANTS.md` #10 separately flags that the reference compose file doesn't even demonstrate the trust-domain separation the threshold guarantee depends on |
| Rate limiting | per-IP/per-client/global-service-tier buckets | SUPPORTED, **misconfigured for the stated 100k-user target** | FACT (see §7) | `rate_limit.rs` constants read this phase |
| Postgres HA/failover | `docker-compose.pg-ha.yml` (3-node Patroni, synchronous replication) | **UNSUPPORTED** at contract time; *the evidence was corrected 2026-10-09 and the support label is the owner's decision* | FACT | ~~single Postgres service in every compose file; no replica, no failover config anywhere in the repo~~ A reference HA config exists (`docker-compose.pg-ha.yml`; `docs/DEPLOYMENT.md` §3c; measured failover in `docs/DESIGN_DELTA.md` #156). CI only renders it (`scripts/check-compose-restart.sh`) and never brings it up. |
| Backup/restore | manual `pg_dump`/restore drill | SUPPORTED, no continuous PITR | LIVE EVIDENCE | matrix "Backup/restore" row: real destroy→restore→re-verify drill passed; no WAL archiving/streaming replication configured anywhere |
| Data retention/erasure policy | — | **UNSUPPORTED** | FACT | matrix "Privacy" row + independently confirmed no route implements real erasure; no retention doc exists in `docs/` |
| Security headers (CSP/X-Frame-Options/Referrer-Policy) | `security::security_headers` middleware (`routes/mod.rs`) | **Implemented** (*corrected 2026-10-09; the support label is the owner's decision*) | FACT + CI test | ~~matrix "Browser" row, disclosed Medium/Low defense-in-depth gap~~ `crates/broauth-server/src/security.rs` sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer` on every response, plus a hash-pinned CSP with `frame-ancestors 'none'` on the HTML pages. Tested in `tests/security_headers_tests.rs` (3 tests), which run in CI's `cargo test --workspace`. `Strict-Transport-Security` is not set by the server. |
| OIDC `max_age` | — | **UNSUPPORTED** | LIVE EVIDENCE | item 130; grepped source, zero handling |
| `dpop_signing_alg_values_supported` in discovery | — | SUPPORTED | LIVE EVIDENCE | item 132, published 2026-09-02 |
| Health/metrics | `GET /health`, `GET /metrics` | SUPPORTED, REQUIRED | FACT | `routes/mod.rs:90-91`, deliberately outside all rate-limit tiers |
| Application-level logging | — | **PARTIAL, systemic gap** | LIVE EVIDENCE | matrix "Observability" row: a real successful login produces zero log lines outside one background task; FROST-failure logging is the one fixed instance |

---

## 2. Security assumptions and threat model

**Primary source**: `docs/THREAT_MODEL.md` (104 lines, read in full this
phase), a 15-item attack/mitigation/residual-risk enumeration covering
database breach, TLS MITM, phishing relay (explicitly **unsolved**, stated
plainly), token theft (DPoP), JWT alg-confusion (structural, type-enforced),
replay, password brute force, insider/malicious-operator threat (FROST
t-of-n), quantum harvest-now-decrypt-later (explicitly out of scope until
v0.2/v0.3), compromised client device (inherent, industry-standard
limitation), AI-agent impersonation (explicitly unaddressed), supply chain,
recovery-secret compromise, admin-credential compromise (no revocation
existed at doc-write time — **now stale, see drift below**), and TOTP
compromise.

**Doc/code drift found, this phase, not present in any prior session's
summary of this file:** `THREAT_MODEL.md`'s own closing "Explicit
non-goals" section states *"Anything requiring a running network service —
v0.1 is a library + CLI test harness ... Everything describing a server
(Auth Server, Token Service, Revocation Service, OIDC bridge) is designed
on paper here but not part of what v0.1 actually builds."* **This is
false of the current repository.** `broauth-server` is a real, running
Axum HTTP service with 20+ routes, a live Docker Compose deployment, a
reverse-proxy reference topology, and the entire OIDC/OAuth surface
enumerated in §1 above — all built, all live-tested. This document was
never updated past an early design-phase snapshot (`docs/CURRENT_STATUS.md`
independently flagged `SYSTEM_ARCHITECTURE.md`/`SECURITY_REVIEW_CHECKLIST.md`
as suffering the same "materially earlier design, no historical marker"
staleness — this phase adds `THREAT_MODEL.md` to that list). **Practical
effect**: every attack/mitigation entry *above* the non-goals section
appears to still describe the real system accurately (independently
plausible against the actual code read for §1), but the document's own
self-description of what has been built is wrong and should not be trusted
verbatim by a reader who hasn't cross-checked it, including an external
auditor.

**Also stale, confirmed this phase**: item 14 (admin credential compromise)
states *"There is no revocation mechanism for a leaked admin credential in
this phase"* — the release matrix independently confirms this residual was
closed (item 66, admin credential revocation now exists and is enforced on
every request via `AdminCredentialRevocationRepository::is_revoked`, route
present in §1's table). `THREAT_MODEL.md` was not updated when that shipped.

**Assumptions this contract carries forward as INFERENCE, not independently
re-verified this phase**: ~~single-instance DPoP `jti` replay cache is
explicitly documented as *not* correct for a multi-instance deployment
(`THREAT_MODEL.md` #6)~~ **CORRECTED — see §3 and DESIGN_DELTA item 141.**
That assumption was carried forward from stale documentation and has now
been falsified: the replay cache is Postgres-backed and shared, two
coordinator replicas do run against one database, and cross-instance replay
rejection is verified live in both directions. The narrower question of
signer
scaling); real-time phishing-relay resistance is explicitly a non-goal,
not a gap introduced by this program.

---

## 3. Deployment models

| Model | Status | Tag |
|---|---|---|
| Single-host `docker-compose.yml` (no TLS, direct `:8080`) | SUPPORTED, extensively live-tested | LIVE EVIDENCE (matrix, most rows) |
| Single-host `docker-compose.yml` + `docker-compose.proxy.yml` (nginx TLS termination) | SUPPORTED, live-tested end to end including failure/hostile-input handling | LIVE EVIDENCE (items 117, 126-127) |
| Multi-host (signers on separate hosts/AZs from the coordinator) | **OUT OF SCOPE for this release — EXPLICIT PRODUCT-SCOPE DECISION, 2026-09-04.** Not claimed as a supported model anywhere in this document, never built, never tested, and no SLA/SLO exists (§5) that would require it. Recorded as a scope decision rather than an open defect so it stops being counted as a release blocker it was never a promise about. **This is a decision, not a proof** — if multi-host or HA is ever advertised, it must be proven first, and this row must move back to UNKNOWN until it is. | SCOPE DECISION | Every measurement to date, including the FROST throughput test, ran on one host over the docker bridge network |
| Kubernetes / orchestrated deployment | **Not attempted anywhere in this repository** | UNKNOWN | No k8s manifests, Helm charts, or orchestration docs exist |
| Horizontally-scaled `broauth-server` (N replicas behind a shared LB) | **SUPPORTED for the coordinator tier — verified behind a real LB with real TLS: round-robin across replicas, no session affinity required, DPoP replay rejected across replicas in both directions, rolling restart at 0.00% unavailability *(scope, 2026-09-21: of `GET /health` probes through the LB — 1,101/1,101 returned 200 (item 142); that is the health path, not logins or token issuance)*, and POST-during-restart measured and fixed (item 144). Signers and Postgres remain single-instance *(scope, 2026-09-21: in this LB stack and the default stack; the optional Patroni overlay `docker-compose.pg-ha.yml` runs three Postgres nodes and its failover was drilled, items 156 and 163)*, which is a separate availability limit, not a coordinator-scaling one.** | LIVE EVIDENCE | `docker-compose.lb.yml`: nginx terminating real TLS in front of TWO replicas on one Postgres and one signer set. Verified (`lb_rolling_upgrade_tests.rs`, DESIGN_DELTA item 142): nginx round-robins across both replicas (20/20 split), **a replayed DPoP proof is rejected even though the client cannot choose which replica sees the original and which sees the replay** (40/40 replays detected), and **no session affinity is required** for that path. Rolling restart of each replica in turn under continuous traffic: **1101/1101 healthy, 0 gateway errors, 0 transport errors, 0 auth bypass (0.00% unavailability)**. POST traffic during a rolling restart is now measured too (DESIGN_DELTA item 144): a real defect was found in the reference LB config (`proxy_connect_timeout` equalled `proxy_next_upstream_timeout`, so the first attempt ate the whole retry budget) causing **28/551 POSTs (5.08%) to 502**; after narrowing connect to 2s and widening the retry budget to 15s, **0/551**. Every observed failure was connect-phase (request never sent), so retrying is safe even with `non_idempotent` deliberately unset. A POST reset *after* being sent remains **UNMEASURED** - `docker compose stop` does not produce that case. Signers/Postgres remain single-instance, and nginx needs pinned upstream IPs (it caches DNS at startup). |

---

## 4. Browser/client support — UI evidence vs. backend HTTP evidence, kept separate

**Real browser-UI evidence** (a browser actually rendered the login page,
ran the WASM OPAQUE client, and drove `fetch`/navigation — not a raw HTTP
client acting as if it were a browser):
- **Chrome**: full register→login→PKCE→token→id_token-verified-against-JWKS→userinfo→logout flow completed, most recently and completely 2026-09-01/02 (matrix "Decision" section, `docs/BROWSER_E2E.md` Phase 3). An earlier session's finding that Chrome was blocked by its own TLS-interstitial tooling issue was independently retested and does not hold in the current environment — corrected, not left stale, per prior notes.
- **Firefox**: independently completed the same full flow, 2026-09-01/02, via a different tool path (`firefox-devtools`) than Chrome's — two distinct engines, neither result inferred from the other (matrix "Browser" row).
- Cookie security (`HttpOnly`/`Secure`/`SameSite=Lax`) confirmed both at the wire level and via a real browser's own `document.cookie` returning empty.
- **A real defect was found only because a real browser was used**: the production login page's own JS was still calling the pre-DPoP-hardening proof function, silently breaking every real login, for a period during which every *other* verification method (this project's own `reqwest`-based test files, hand-crafted Python DPoP proofs acting as an RP) reported success. This is the concrete argument for why this section keeps the two evidence types separate rather than treating a backend-only pass as "browser tested."

**Re-established on the CURRENT artifact, 2026-09-04, and now automated**
(`tests/e2e-browser/`, DESIGN_DELTA item 146). The evidence above was real
but belonged to an older build; per this document's own rule, historical
PASS is not current-artifact PASS. Both engines were re-driven against
image `sha256:a42c2cff8892` through the real nginx/TLS proxy, by scripted
Selenium rather than interactive tooling, so it is repeatable rather than a
one-off session result:

- **Chromium 150.0.7871.181** and **Firefox 140.13.0esr**, independently:
  authorize → real login UI → registration and login through the UI →
  PKCE → callback carrying `code` with correctly echoed `state` → the code
  redeemed for real tokens whose `nonce` matched. Reported as *Chromium*,
  not Chrome: the installed `chromedriver` (150) matches Chromium, while
  the branded `google-chrome` here is 152 and cannot be driven by it.
- **Negative paths, both engines**: a wrong password fails visibly and does
  **not** redirect; a wrong TOTP code reports `TOTP code invalid` and leaves
  the form usable.
- **TOTP through the real UI, both engines** — the first automated browser
  cover for DESIGN_DELTA item 137, where the served page had no TOTP support
  at all and silently locked out every enrolled account.
- **Cookie hardening observed from inside the browser**: `document.cookie`
  returns empty while `broauth_session` carries
  `httpOnly=true, secure=true, sameSite=Lax`.

Still **UNKNOWN for the browser surface**: logout/post-logout behaviour (the
minimal login page exposes no logout control), browser-driven refresh, and
any engine other than these two.

**Backend HTTP-exchange evidence, correctly not labeled "browser tested"**:
The FROST throughput test (`docs/FROST_SCALE_REPORT.md`), the multi-actor
distributed-load test (item 129), and most of the DPoP negative-matrix
coverage all drive `/v1/oidc/token`, `/v1/oidc/userinfo`, etc. directly via
`reqwest`/hand-crafted proofs, deliberately bypassing the browser and login
page entirely (RP-side token/refresh exchange is inherently backend-to-
backend in this architecture — the browser's own DPoP key never leaves the
WASM sandbox to reach these endpoints in the real flow). This is legitimate
and necessary for load-testing at these volumes, but it is **not** evidence
about the login page, WASM client, or any browser-rendered surface.

**Explicitly UNKNOWN — not tested by anything in this repository's
history**: Safari, Edge, any mobile browser, any OIDC/DPoP client library
other than `openid-client` (and that library only for discovery/JWKS plus
one forced-non-default-key full-flow pass — its own default ES256 key type
required a server-side fix, item 132, to work at all).

---

## 5. Availability targets / recovery objectives

**No RTO/RPO target is stated anywhere in this repository's docs.** This
contract establishes reasoned defaults since the parent program requires
one; these are INFERENCE, not measured, and not yet agreed with any
stakeholder:

- **RPO**: FACT — no continuous WAL archiving or streaming replication is
  configured anywhere (`docker-compose.yml`, `docker-compose.proxy.yml`,
  read this phase — single `postgres` service, no replica). The real RPO
  today is *however much time has elapsed since the last operator-run
  `pg_dump`* — an externally-scheduled cadence this codebase provides no
  tooling for. **INFERENCE default, for this contract only**: RPO ≤ 1 hour
  requires the operator to schedule `pg_dump` at least hourly; nothing here
  enforces or verifies that cadence.
- **RTO**: LIVE EVIDENCE that a full destroy→restore→re-verify drill
  *succeeds* (matrix "Backup/restore" row — three independent proofs:
  session survival, `id_token` re-verification, and a brand-new
  post-restore registration using the restored signer key shares). **The
  drill's own duration was never stopwatched** — the matrix states this
  precisely as "RTO... UNKNOWN-precisely rather than invented a number,"
  and this contract carries that forward rather than inventing a figure
  now.
- **Availability target**: no SLA/SLO exists anywhere in this repository.
  INFERENCE default for later phases to react to, not a commitment:
  three independent, single-instance failure domains exist today
  (Postgres, the coordinator, and the reverse proxy each have zero
  redundancy in every tested topology) — so no availability target above
  whatever a single-instance-per-tier deployment can offer is currently
  achievable without additional work this program has not yet scoped.

---

## 6. Privacy requirements

FACT, this phase (independently confirmed, not just cited from the matrix):
grepped the entire server crate for any hard-delete/erasure code path —
none exists. `DELETE /v1/me` and the admin disable endpoint are both
soft-disable only (`account_status` flip plus session revocation); the
user row and real email address persist indefinitely in Postgres. Claims
and credential metadata are stored in plaintext at rest (per
`THREAT_MODEL.md` #1's own residual-risk note — OPAQUE protects the
password-equivalent record, nothing else). **No data-retention or erasure
policy document exists anywhere in this repository.** This is a genuine,
disclosed, unresolved product-scope gap — GDPR/CCPA-style "right to
erasure" is not implementable today without direct database access
outside the API. Not this phase's job to write that policy (a product/
legal decision), but it is a REQUIRED input to the parent program's own
"privacy requirements" gate and currently has no answer.

---

## 7. The 100k-user workload model

**The floor given (do not re-derive)**: 100,000 users on 3600-second
access tokens implies **27.8 refresh req/s sustained** as a floor —
already measured, `docs/FROST_SCALE_REPORT.md`. That report's own framing
implicitly treats "100k users" as **100,000 concurrently-active sessions,
continuously, at all times** (every one of the 100k holds a live session
needing an hourly refresh, all day, every day) — this is a deliberately
conservative *ceiling-style* floor, not a typical diurnal traffic curve.
Worth stating plainly since it changes how "supports 100k users" should be
read: **Model A** below is what was actually tested; **Model B** is a more
realistic product-usage estimate, presented separately because the parent
program asks this contract to show the reasoning, not just repeat the
already-measured number.

**Model A — sustained peak / "floor," matches what FROST_SCALE_REPORT.md tested:**
- Concurrent active sessions: 100,000 (INFERENCE — this is what the given 27.8 req/s figure implies, not itself independently derived)
- Refresh rate: 27.8 req/s sustained (LIVE EVIDENCE, `docs/FROST_SCALE_REPORT.md` §3 — PASS, p99 12.9ms, 0% errors), 56 req/s 2x-headroom target also PASS (p99 11.2ms, 0% errors)
- Measured ceiling: ~2000-2200 req/s (LIVE EVIDENCE, same report), ~72-79x this floor before breaking, root-caused to a container fd ulimit, not FROST/signer capacity

**Model B — DAU-based, more realistic, INFERENCE/ASSUMPTION (no data exists to calibrate this — a labeled product assumption, not a measurement):**
- Registered users: 100,000 (given)
- Daily active fraction: **assumed 25%** (a generic, mid-range consumer-auth DAU/registered assumption — nothing in this repository's docs specifies a real figure; if the actual product has a different DAU profile, every number below scales linearly with it) → 25,000 DAU
- Peak-hour concurrent-session overlap: **assumed 20%** of DAU hold a live session simultaneously during the peak hour (a session ≈ one 3600s access-token lifetime) → ~5,000 concurrent sessions at peak
- Refresh rate at peak under Model B: ~5,000/3600 ≈ **1.4 req/s** — roughly 20x *below* the Model A floor that was actually tested
- New-login burst rate at peak: **INFERENCE**, assuming ~1.2 logins/DAU/day with 30% of daily logins landing in the peak hour → 25,000 × 1.2 × 0.30 / 3600 ≈ **2.5 logins/sec** at peak. ~~This has never been measured by anything in this repository.~~ **MEASURED — see DESIGN_DELTA item 143.** Server-side cost of a complete login is **~11ms** (`login/start` 3.0-3.7ms + `login/finish` 6.0-7.7ms, six consecutive isolated runs), i.e. comparable to a refresh, and a sustained **9.84 logins/s with 0.00% errors** was driven with the coordinator under 5% CPU. That is ~4x this inferred peak. The **server's** login ceiling remains UNKNOWN: OPAQUE puts the password KDF on the client by design, so the load generator itself saturates at ~17 logins/s (~430ms of Argon2 per login blocking one of 8 worker threads) long before the server does. Login is OPAQUE-driven (Argon2-dominated, `docs/PERFORMANCE_REPORT.md`'s unrelated single-host bench cites ~27ms p50 for login under a *different*, non-representative test — not re-derived or re-cited as evidence for this figure) plus TOTP for enrolled accounts. **UNKNOWN**: whether ~2.5 sustained login/s (a genuinely different code path — OPAQUE server-side crypto, not a FROST ceremony) holds up the way the refresh path just did. Not covered by `FROST_SCALE_REPORT.md`, which tested refresh only. A real gap for whichever later phase measures the FROST_SCALE_REPORT's stated UNKNOWNs.

**Reconciling A and B**: Model A is the one actually tested and it passed
with wide headroom (72-79x). Model B, the more realistic estimate, is
trivially covered by that same result since its peak refresh demand is
lower than Model A's. **The open question this contract surfaces is not
whether refresh throughput supports 100k users — that's answered — it's
whether the *other* traffic classes (new logins, general API calls,
registration bursts) have been measured at all. They have not**, beyond
the narrower item 129 distributed-actor test (25 concurrent registrations,
correctly 429'd past `SERVICE_EXPENSIVE_CAPACITY = 20`).

**General API traffic (userinfo, admin)**: **UNKNOWN**, no request-mix
model exists in this repository, and no dedicated capacity test has been
run for `userinfo` at any comparable scale to the refresh test. INFERENCE
only: userinfo calls likely track RP resource-fetch patterns (unmeasured);
admin traffic is operator-only and negligible at any of these scales.

**DB throughput / pool sizing**: FACT (`main.rs:97-98`, read this phase):
`PgPoolOptions::new().max_connections(10)`. **This is not undersized for
the demonstrated pattern, contrary to what a naive first read of "10
connections vs. 100k concurrent sessions" might suggest** — `LIVE EVIDENCE`,
`FROST_SCALE_REPORT.md` §1 and §3: the refresh-token transaction commits
*before* the FROST ceremony's network round trips ever begin (confirmed by
statement order, not assumed), so no connection is held for the ~2-10ms
ceremony cost; `pg_stat_activity` stayed flat at 19 (cluster-wide) across
every tested load level up to and including the one that broke the
coordinator on fd exhaustion, with zero pool-exhaustion signal at any
point. Whether this same non-blocking property holds for the *login* path
(OPAQUE has real server-side computation, unlike a pure DB read) is
**UNKNOWN** — not tested by anything cited above.

**FROST/signer throughput**: already answered, LIVE EVIDENCE, cite only —
~2000-2200 req/s ceiling (container fd default, not signer capacity),
28-56 req/s floor/headroom both clean. See Model A above.

**Rate-limit behavior at this scale — a real, currently-unresolved gap,
FACT this phase**: `crates/broauth-server/src/rate_limit.rs`, read and its
constants independently confirmed this phase:

```
LOGIN_RATE_LIMIT = 5        ADMIN_RATE_LIMIT = 20      DEFAULT_RATE_LIMIT = 100
EXPENSIVE_RATE_LIMIT = 5    CLIENT_RATE_LIMIT = 100
SERVICE_CHEAP_CAPACITY = 250.0        refill ≈ 4.1667/s   (250/60)
SERVICE_EXPENSIVE_CAPACITY = 20.0     refill ≈ 0.333/s    (20/60)
```

`/v1/oidc/token` (which carries all refresh traffic) sits in the "cheap"
tier's global service-protection bucket alongside every other client and
IP combined. **At shipped defaults, that single global bucket caps *all*
cheap-tier traffic system-wide at ~4.17 req/s — roughly 6.7x below the
already-measured 27.8 req/s Model-A floor, and this is true regardless of
which workload model (A or B) is used, since even Model B's realistic
1.4 req/s peak plus any other cheap-tier traffic sharing the same global
bucket (userinfo, discovery, jwks, revoke) would contend for the same
~4.17 req/s ceiling.** This is not a hypothetical: `FROST_SCALE_REPORT.md`
had to deliberately, temporarily bypass this exact limiter to run its own
test at all, and disclosed doing so. **This is the one concrete, load-
bearing capacity finding this contract adds beyond what was already
measured: as shipped, this system cannot actually serve its own stated
100k-user refresh floor without a rate-limiter reconfiguration.** This is
a policy/tuning gap, not a code defect (the mechanism itself works
correctly, per the abuse-controls matrix row) — but it is REQUIRED, not
optional, for the stated target, and is currently unresolved.

**CPU/memory/network saturation — UNKNOWN, a real gap in the just-completed
FROST test, not carried over from an older report**: confirmed this phase
by grepping `docs/FROST_SCALE_REPORT.md` for any CPU/memory/`docker stats`
content — **none exists**, despite the original task that produced that
report explicitly asking for "CPU/mem of each signer AND the coordinator
(docker stats)." The report's own root-cause analysis (container fd
ulimit) implies file-descriptor pressure was the binding constraint, not
CPU or memory, but this is inference from the failure mode, not a measured
resource curve. No CPU/memory numbers exist anywhere in this repository
for any load level tested to date.

**Failure scenarios**:
- Signer down during sustained floor-rate load: LIVE EVIDENCE, `FROST_SCALE_REPORT.md` §4 — zero impact on completion or error rate, transparent 2-of-3 failover.
- Postgres down: LIVE EVIDENCE, matrix "Failure/recovery" row — fails closed, recovers cleanly; multi-node Postgres HA/failover itself is UNKNOWN (there is no HA to fail over between).
- Coordinator restart: LIVE EVIDENCE, matrix "Reproducibility" row — the historical restart-idempotency defect (item 115) is fixed and live-reproduced across 5 consecutive cycles.
- Network partition between coordinator and signers specifically (as opposed to a signer simply being stopped): **UNKNOWN** — not the same fault as "signer down," never independently tested.

---

## 8. Summary — what this phase found that prior sessions' summaries did not carry forward

1. **Artifact identity is currently ambiguous** (§0) — committed `HEAD` vs. a working tree with independent uncommitted changes from two different unreconciled sessions, none of which matches the one image digest the full security matrix was actually tested against.
2. **`THREAT_MODEL.md` contains a false self-description** (§2) — its own text says no server exists; a full server has existed and been live-tested for most of this project's history. Content above that line still appears accurate on inspection, but the document should not be trusted uncritically by a future reader, including an external auditor.
3. **Hard account/data deletion does not exist anywhere in the codebase** (§1, §6) — independently grep-confirmed, not merely cited. A real, currently-undocumented product/privacy gap.
4. **Rate limiting, as shipped, cannot serve the stated 100k-user floor** (§7) — the global "cheap" bucket's ~4.17 req/s ceiling sits ~6.7x below the already-measured 28 req/s refresh floor. This was previously noted as an aside in `FROST_SCALE_REPORT.md`; this contract elevates it to a named, required-and-currently-failing capacity gate.
5. **CPU/memory/network resource data was never captured** for any load level tested in this project's history, including the FROST throughput test that was explicitly asked to capture it.
6. **Login-path throughput (as opposed to refresh-path throughput) has never been load-tested at all** — a distinct code path (OPAQUE server-side crypto vs. a pure DB-plus-FROST-ceremony path) with its own unknown capacity envelope.

None of the above changes the standing `DECISION: NO-GO` (external audit is
still the only truly unclosable gate) — but items 3, 4, and 6 are real,
newly-surfaced, currently-open gaps against the parent program's own
"every declared supported feature must actually be usable" and "measure
the exact final artifact" rules, and should be treated as required work
for later phases of this program, not optional polish.
