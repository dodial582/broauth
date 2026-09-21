# Production Readiness — Phase 2 (Measure, Verify, Red-Team)

> **Superseded statements (reconciliation 2026-09-21).** This document was last
> revised at `9d61dc0` (2026-08-31). Measurements made after that date make some
> of its statements out of date; they are left in place and listed here rather
> than rewritten:
>
> - **Throughput "UNKNOWN"** ("No load/throughput ceiling was found or measured", "stays UNKNOWN for *throughput/capacity*", "throughput/concurrency remains UNKNOWN"): sustained throughput was
>   measured on 2026-09-04 — 1,795 token refreshes/s and 9.84 logins/s
>   (`DESIGN_DELTA.md` #140, #143). What is still unmeasured is the **saturation
>   ceiling**: the load generator broke before the server in every case.
> - **"broader HA/Postgres-failover still untested"** (the section M row): the optional Patroni
>   overlay's failover was drilled afterwards (#156, #163). It remains untested
>   for Kubernetes, where it is not templated.
> - **Test counts** ("124 passed" and "115 passed, 0 failed, 6 ignored"): snapshots at this
>   document's revision. At the RC1 commit `db4d342`, `cargo test --workspace` is
>   264 passed, 0 failed, 35 ignored (CI run `34915004022`).

Builds on `docs/READINESS_TRIAGE.md` (Phase 1, read-only triage, 0 areas
BROKEN). This pass MEASURES the Phase-1 UNKNOWNs (Q performance, P supply
chain, O Docker hardening), does a real live-browser verification pass,
and red-teams every prior PASS. Evidence tags: **FACT** (run/read live
this session), **EXTERNAL** (cited spec), **INFERENCE** (labelled),
**UNKNOWN**, **NOT-IN-SCOPE**.

**Correction (post-restart recovery pass):** this header and §5 as
originally written said the red-team finding below was found but
deliberately left unfixed pending a user design decision. That was
true only for the portion of the session in which it was written. Later
in the same session lineage, the design decision was made and the fix
was implemented, tested, and live-verified against the real container
(`docs/DESIGN_DELTA.md` item 111) — the GATES table below (area T) and
`docs/READINESS_TRIAGE.md` were updated to reflect this at the time,
but this header, §5's closing paragraph, and the Blockers/DECISION
section were not, leaving this document internally contradictory
(gates table said PASS, prose said NO-GO) until this correction. Fixed
by editing this document to match its own gates table, not by silently
rewriting history: the original red-team narrative in §5 is left intact
below as an accurate record of what was found and when — only the
stale "not fixed" framing and the final decision are corrected.
Independently re-verified on 2026-08-30 during machine-restart recovery,
not just recalled: `git diff` confirmed the fix's code is real and
matches this document's own description, and a fresh
`cargo test --workspace` reproduced the fix's own claimed **124 passed,
0 failed, 6 ignored**. That fix is now committed
(`7438636`, "fix: per-IP rate limiting with trusted-proxy XFF handling")
and pushed to `origin/main`.

## 0. Environment restore and baseline re-verification

FACT: `docker compose up --wait --build` reproduced the exact
Phase-1-documented restart gotcha live again (`dkg-setup` exit 1,
`service_completed_successfully` gate blocking `broauth-server`) —
second independent live reproduction of the same restart bug, further
corroborating it's real and not a one-off. Recovered via the documented
workaround, `docker compose up -d --no-deps broauth-server`; full stack
(postgres, 3 signers, coordinator) healthy afterward.

FACT: `cargo test --workspace` → 115 passed, 0 failed, 6 ignored,
matching Phase 1 exactly. All 6 ignored suites (byzantine_signer_tests
x2, e2e_real_processes, dpop_negative_matrix_live_docker,
full_oidc_e2e_live_docker, mid_ceremony_failure_tests) run explicitly
against the live container this session — 121/121, 0 failures, no
regression. One benign environmental hiccup along the way, not a code
defect: `e2e_real_processes` needs `DATABASE_URL` passed explicitly on
the outer command by design (it spawns real separate OS subprocesses
that each need it) — `docs/RUNBOOK.md` already documents this exact
invocation; my first attempt omitted it, got a clean panic naming
exactly what was missing, second attempt with the documented recipe
passed clean.

## 1. MEASURE: Q — Performance (previously UNKNOWN)

No bench harness existed in the repo (confirmed again this session).
`broauth-cli` cannot be used for this: reading its actual source
(`crates/broauth-cli/src/bin/broauth.rs`) shows it is **entirely
in-process/local-state** — its own comment says `// DEV ONLY — replace
with server HTTP in v0.2` — it never makes an HTTP call to the real
server at all. This is a sharper, previously-not-fully-stated version
of Phase 1's "internal test harness" characterization.

FACT: built a one-off benchmark reusing the exact same real OPAQUE/DPoP
client crypto as `crates/broauth-server/tests/full_oidc_e2e_live_docker.rs`
(not committed to the repo — lives in the session scratchpad, offered
below as a follow-up if the user wants it made permanent), run against
the live Docker deployment. Paced against the server's **real**
configured rate-limit tiers rather than fighting them (see the red-team
finding below for why this mattered more than expected).

| Operation | n | mean | p50 | p95 | p99 |
|---|---|---|---|---|---|
| GET /health (no rate limit) | 300 | 0.145ms/req (aggregate) | 1ms | 2ms | 11ms |
| GET /.well-known/openid-configuration | 50 | — | 1ms | 1ms | 2ms |
| GET /.well-known/jwks.json | 50 | — | 1ms | 1ms | 2ms |
| login/start (OPAQUE ke1, real Argon2 server-side) | 10 | 2.85ms | 2.88ms | 4.04ms | 4.04ms |
| login/finish (OPAQUE ke3 + DPoP verify) | 10 | 25.08ms | 24.56ms | 28.33ms | 28.33ms |
| login start+finish combined | 10 | 27.93ms | 27.43ms | 31.21ms | 31.21ms |
| authorize/complete + authorize-with-session (2 round trips) | 7 | 5.77ms | 5.59ms | 7.34ms | 7.34ms |
| /token (PKCE verify + FROST-signed id_token issuance) | 7 | 5.77ms | 6.06ms | 6.65ms | 6.65ms |
| full authorize→token flow (register+login included) | 7 | 77.67ms | 77.85ms | 87.92ms | 87.92ms |
| /userinfo (DPoP validation, live boundary) | 90 | 1.20ms | 1.08ms | 1.54ms | 2.41ms |
| FROST signer round-trip (server-side, `signer_latency_seconds`) | 35 | 2.73ms | (all 35 samples <5ms bucket) | — | — |

FACT, important caveat on sample sizes: n is small (7-10) for the
login-tier-gated measurements specifically **because** the real
configured `LOGIN_RATE_LIMIT=5/60s` (see red-team finding) made a large
N impossible to gather honestly without either violating the real
production configuration or measuring 429s instead of service latency.
Every sample above is a 100% real, successfully-completed request
against the live server, never synthetic — but treat the login-tier
rows as indicative, not a tight statistical bound. `/health` and
`/userinfo` (default tier, no per-login-attempt cost) have much larger,
tighter samples.

FACT, corroborating: the real browser's own WASM client prints its own
client-side crypto timing during the live-Chrome pass below —
`register_start (includes OPRF blind): 12.0ms`,
`register_finish (includes Argon2 envelope open): 94.1ms` — consistent
order-of-magnitude with the server-side numbers above (Argon2 dominates
both sides, as expected).

> **UNVERIFIED (reconciliation 2026-09-21):** `register_start` 12.0 ms / `register_finish` 94.1 ms cite no command or commit, and they **disagree with DESIGN_DELTA #43**, which records the same `register_finish` measurement as **94.8 ms**. Would be verified by a committed browser-timing harness run at a named commit.

**No load/throughput ceiling was found or measured** — every number
above is single-request latency, not concurrent capacity; genuinely
stress-testing throughput was not attempted (would itself require
either many source IPs/accounts or deliberately loosening the rate
limiter, neither in scope here). Q moves from UNKNOWN to
PASS-WITH-EVIDENCE for *latency*, stays UNKNOWN for *throughput/capacity
under concurrent load*.

## 2. MEASURE: O — Docker/runtime image hardening (previously PARTIAL)

FACT, all confirmed live via `docker inspect`/`docker run --entrypoint`/
`docker history` against the actual built images, not read from source
alone:

- **Size**: `broauth-broauth-server` 103MB, `broauth-dkg-setup` 92.2MB,
  each signer image 79.5MB. Reasonable for a `debian-slim`-based Rust
  service; no toolchain bloat.
- **Non-root**: all four images run as `uid=10001(broauth)
  gid=999(broauth)`, confirmed by literally running `id` inside each.
- **No build toolchain in runtime**: `which cargo`/`rustc`/`gcc` all
  fail (exit 1) inside the running `broauth-server` image — real
  multi-stage separation holds.
- **Entrypoint/signal handling**: `broauth-server` and `broauth-signer`
  use exec-form array entrypoints directly (`["/usr/local/bin/broauth-server"]`)
  — SIGTERM reaches the binary with no intermediate shell to eat it.
  `dkg-setup`'s entrypoint is a shell script, but reading it confirms
  its last line is `exec /usr/local/bin/dkg-setup` — the shell process
  is correctly replaced, not spawned as a child, so signal forwarding
  is correct there too. No `tini`/`dumb-init` present or needed given
  the exec-form pattern is used consistently.
- **Stale HEALTHCHECK, re-confirmed live, still present**: exactly
  Phase 1's finding — `docker inspect`'s `Healthcheck.Test` is still
  `["CMD-SHELL", "nc -z 127.0.0.1 8080 || exit 1"]`, a bare TCP check,
  even though the real, richer `GET /health` (component-level status)
  has existed since release blocker B2. Not fixed this session (see
  §6 — a Phase-1-identified PARTIAL, intentionally left for the user
  to greenlight, not auto-applied).
- **New, minor, same-family finding**: the runtime image has a real
  shell (`sh`, standard/expected for a `debian-slim` base — not itself
  a defect) and, specifically, `nc` (netcat) — installed only to
  support the stale TCP healthcheck. Once the healthcheck is fixed to
  hit real `/health` over HTTP, `nc` becomes removable too, shrinking
  attack surface slightly further. Bundled with the existing
  healthcheck fix recommendation, not a separate item.
- **Secrets**: `docker history --no-trunc` shows no secret material,
  passwords, or keys baked into any layer — only a `VOLUME [/secrets]`
  declaration and a `chown` of that (empty) directory.

O moves from PARTIAL to **PASS-WITH-EVIDENCE, one known stale-config
item carried forward** (the healthcheck — cosmetic/monitoring-fidelity,
not a security hole: the TCP check still correctly reflects "process is
listening," it just doesn't reflect the richer dependency-aware health
`/health` now offers).

## 3. MEASURE: P — Supply chain (previously PARTIAL)

FACT: `cargo deny check` exit code is genuinely **0** (Phase 1's "clean"
claim holds at the policy-gate level) — but re-running it with full
output captured, not just `tail -1` of it, surfaces **24 real warnings**
a `tail -1`-based sweep completely hides:

- 23 `warning[duplicate]`: two resolved versions each of base64,
  block-buffer, chacha20, const-oid, cpufeatures, crypto-common,
  curve25519-dalek, digest, fiat-crypto, getrandom, hashbrown, hkdf,
  hmac, hybrid-array, rand, rand_core, sha2, syn, thiserror,
  thiserror-impl, tower-http, untrusted, windows-sys. FACT:
  `[bans] multiple-versions = "warn"` in `deny.toml` is why these don't
  fail the build — a deliberate policy choice already in the file, not
  an oversight, but worth naming since 23 is a lot of quiet duplication.
- 1 `warning[yanked]`: **`chacha20 0.10.1` was yanked from crates.io**
  (confirmed live via the crates.io API, not assumed) — pulled by
  `newpavlov` (Artyom Pavlov, the actual RustCrypto maintainer, not a
  suspicious actor), 2026-08-27, 3 days before this audit. No
  `yank_message` given, and `cargo audit` (run fresh this session, not
  previously attempted in Phase 1 — it was available via
  `~/.cargo/bin/cargo-audit`) found **no RUSTSEC advisory** tied to it —
  so this is not a known CVE, but yanked-and-unexplained 3 days after
  publish reads as a quality/regression pull, not routine. It's
  transitive: `chacha20 ← rand 0.10.2 ← broauth-token` and
  `← sqlx-postgres 0.9.0`; broauth's own `Cargo.toml` doesn't pin it
  directly. `cargo update -p chacha20` is cargo-deny's own suggested
  remediation.

FACT: `cargo audit` (freshly run, not in Phase 1) found exactly the same
two things `cargo deny` already knew about — RUSTSEC-2023-0089
(atomic-polyfill, already justified/documented in `deny.toml`) and the
chacha20 yank — no additional advisories. No SBOM tooling still exists
anywhere in the repo (re-confirmed, matches Phase 1).

P moves from PARTIAL to **PARTIAL, more precisely characterized**: the
deny-policy gate is genuinely green, but "clean" undersold 24 live
warnings a routine `tail -1`-based CI check would never surface. Neither
the yank nor the duplicates are urgent (no known CVE, and Rust's
per-version-namespacing means duplicate versions don't collide at
runtime the way they might in other ecosystems) — but they're real, and
now actually visible for a decision, which they weren't before this
pass.

## 4. Live Chrome verification

Tools loaded via the deferred-tool ToolSearch bootstrap as instructed.
Ran a genuine, real, unscripted browser flow — not a repeat of the
Rust-level `full_oidc_e2e_live_docker` test, but the actual thing a
human user would do:

FACT: registered a real dynamic OIDC client via `curl` (`client_id`
`9P1MwnRK2WRQ_iiQbEadAadufgoLSPCm`), then drove the entire rest of the
flow through the real browser: navigated to `/v1/oidc/authorize` with
real PKCE S256 params → correctly redirected to `/v1/oidc/login`
(login page rendered, all original query params preserved in the
redirect target) → typed a fresh email/password into the real form →
clicked **Register** (real OPAQUE registration completed; the page's
own WASM client printed real client-side timing) → clicked **Log in**
→ the browser, entirely on its own via the page's `fetch()`-driven
completion + a real top-level navigation, ended up at
`http://localhost:9999/callback-browsertest?code=...&state=browsertest1`
— a real, live-issued authorization code and the correct round-tripped
`state`, reached via genuine browser navigation, not a scripted HTTP
client.

FACT: navigated back to `http://localhost:8080` (same origin the
session cookie was set on) and ran `document.cookie` via
`javascript_tool` — **returned an empty string**, i.e. the
`browser_sessions` cookie is confirmed genuinely invisible to page
JavaScript, real behavioral (not just source-read) confirmation that
`HttpOnly` is actually honored by a real browser for this real cookie.
FACT (source-read, `crates/broauth-server/src/routes/oidc/authorize.rs`):
the same cookie is also built with `.secure(true).same_site(SameSite::Lax)`.
`Secure`+`HttpOnly` are now both real-browser-and-source confirmed;
`SameSite=Lax` is source-confirmed but not independently re-derived
from a live cross-site test this session.

INFERENCE on login/authorize CSRF: classic ambient-cookie CSRF doesn't
apply to `/v1/auth/login/finish` or `/v1/oidc/authorize/complete` —
both require a DPoP proof signed by a client-held private key
established via a real prior OPAQUE exchange, not forgeable by a
cross-site attacker who only controls the victim's cookie jar. The one
genuinely cookie-only-authenticated step is the second `GET
/v1/oidc/authorize` (reads the session cookie to mint a code) — its
CSRF-relevant mitigation is the OAuth-standard `state`+PKCE
`code_challenge` binding (both already confirmed live, Phase 1 and
this session), the same mechanism this protocol has always relied on
for exactly this attack class (authorization-code-injection / login
CSRF). Not independently penetration-tested this session (e.g., did
not attempt to actually forge a cross-site authorize request against a
real victim session) — this is reasoned from the protocol mechanics
and confirmed-present controls, not an empirical attack attempt.

> **UNVERIFIED (reconciliation 2026-09-21):** "confirmed live" names no run, commit, or command. Would be verified by citing the test or drill that exercises this binding and the commit it ran on.

FACT: **one real transient tool hiccup**, disclosed for completeness —
`Page.captureScreenshot` twice timed out (30s) immediately after clicks
that triggered navigation; `read_console_messages`, `read_network_requests`,
and `read_page` all responded normally throughout, and a subsequent
screenshot/click succeeded. Root cause not chased further since it
self-resolved and other evidence (the final landed URL with a real
code) is more authoritative than a screenshot would have been; noting
it rather than silently omitting it.

**Not independently re-tested live this session**: the DPoP negative
matrix and authorization-code replay-rejection (both already proven
live via `dpop_negative_matrix_live_docker`/`full_oidc_e2e_live_docker`
at the same trust boundary — re-running them through a browser adds
`XMLHttpRequest`/`fetch` header semantics on top of an already-real HTTP
boundary, not a new trust boundary, so this was skipped as low
incremental value rather than duplicated for its own sake). Logout:
confirmed via `docs/API_DESIGN.md` that "logout" is `POST
/v1/token/revoke` (an authenticated API call, not a login-page UI
button — the login page correctly has no logout control, it's not an
account dashboard) — not independently re-exercised live this session;
already covered by the passing `rate_limit_tests.rs`/session tests in
the 121-test baseline.

D (Browser E2E) moves from PARTIAL to **PASS-WITH-EVIDENCE** — this
session supplies the real, live-browser-driven run Phase 1 could only
cite from a prior session's record.

## 5. Red-team finding — rate limiting is a GLOBAL bucket, not per-client

**This is the most significant finding of this audit.** Downgrades
Area T.

FACT (source, `crates/broauth-server/src/rate_limit.rs::enforce` +
`crates/broauth-server/src/repository/rate_limit_counters.rs::increment_and_get`):
every rate-limit bucket key is constructed as `format!("{tier}:{matched_path}")`
— the **route pattern only**. There is no caller IP, account, session,
or any other per-client dimension anywhere in the bucket key, the
Postgres `rate_limit_counters` table schema, or the SQL that increments
it. The counter is a single, global, deployment-wide value per
(tier, route, 60s window) — shared identically by every user and every
unauthenticated caller on the internet.

FACT, empirically demonstrated live, not just read from source: sent 5
POSTs to `/v1/auth/login/start` with a nonexistent email and deliberately
malformed OPAQUE data (each correctly rejected `400` — proving the
handler's own input validation is fine and, critically, that the
rate-limit counter increments **before** any validation, since it's
`route_layer` middleware wrapping the handler). Immediately afterward, a
sixth request — well-formed, a completely different simulated user's
email — was rejected `429 {"error_code":"rate_limited",...}`.

**Practical impact**: any single unauthenticated source can send 5
trivial, free, malformed requests to `/v1/auth/login/start` and lock
out **every legitimate user's login attempts, system-wide**, for the
remainder of that 60-second window — repeatable indefinitely, forever,
for free. The identical flaw applies independently to each of the other
7 login-tier endpoints (register/start, register/finish, login/finish,
recovery/register, recovery/redeem, totp/enroll, totp/confirm — each
gets its **own** 5-req/60s global bucket, since `matched_path` differs
per route) and to every default-tier endpoint at the higher 100-req
threshold (authorize, token, userinfo, well-known discovery/jwks,
oidc/register, /me, token/revoke) and the 20-req admin tier.

This is a materially different, more severe property than what Phase
1's Area T evidence actually established. Phase 1 correctly verified
the mechanism's **cross-instance correctness** (`cross_instance_tests.rs`
proving the Postgres-backed counter is correctly shared/synced across
multiple `broauth-server` instances) and that limits are enforced at
all — both still true, re-confirmed live this session. What Phase 1
never checked, because nothing prompted it to, was **what dimension**
the shared budget is keyed on. A rate limiter whose entire purpose is
"stop one bad actor from exhausting a shared resource" instead makes
the shared resource trivially exhaustible **by any one actor, against
everyone** — arguably worse for availability than having no rate
limiter on these specific endpoints at all, since it hands an
unauthenticated caller a free, zero-cost, indefinitely-repeatable
denial-of-service switch for core account functionality.

> **UNVERIFIED (reconciliation 2026-09-21):** "re-confirmed live this session" is not a retrievable artifact. Would be verified by a run ID or commit plus the command used.

**Deliberately not fixed in this session.** This needs a real design
decision, not a mechanical patch: keying on caller IP is the obvious
first instinct, but this deployment has no reverse-proxy example yet
(Area S's already-known gap) — naively trusting a raw TCP peer address
works today (no proxy in front) but would need careful, explicit
trusted-proxy `X-Forwarded-For` handling the moment a real reverse
proxy is added, or it becomes trivially spoofable. Per-account keying
doesn't work for the pre-authentication endpoints where the whole point
is defending an *unauthenticated* surface. A hybrid (per-IP AND a much
higher global ceiling as a backstop) is a reasonable direction but is a
real architectural choice with its own trade-offs the user should make,
not one an unattended audit pass should decide and silently ship.
Flagging loudly and specifically instead, per this session's explicit
instruction to never make unilateral security-relevant changes.

**Correction: this paragraph describes the state at the moment this
section was written, not the session's end state.** The design
decision this paragraph asked for was made later in the same session —
landing on exactly the hybrid this paragraph names (per-IP bucket at
the existing tight limits + a 50x global ceiling backstop) plus the
trusted-proxy `X-Forwarded-For` handling it flagged as needed. See
`docs/DESIGN_DELTA.md` item 111 for the full account and §0's/this
document's own header for independent re-verification. The paragraph
is left otherwise unedited as an accurate record of the reasoning that
led to that design.

**T downgrades from Phase 1's PASS-WITH-EVIDENCE to BROKEN, then back
to PASS-WITH-EVIDENCE once fixed later this session (see correction
above and GATES table).** The
mechanism works exactly as coded and is correctly synced across
instances — but what it does is not what "rate limiting" is understood
to mean, and it's now a confirmed, live-demonstrated, zero-cost,
unauthenticated denial-of-service vector against core account
functionality for the whole deployment.

> **UNVERIFIED (reconciliation 2026-09-21):** "confirmed, live-demonstrated" cites no run, commit, or command. Would be verified by naming the drill and the commit it was run on.

## 6. U/V — recommend, don't build

**U — Multi-tenancy/isolation.** Confirmed again this session
(re-grepped): zero mentions of "tenant" in code or docs; `IssuerConfig`
(OPAQUE server config + FROST key material) is a single process-wide
value, not namespaced. **Recommendation**: do not build in-app
multi-tenancy. The FROST key material and the coordinator-authorization
invariant (`docs/AUDIT_SUMMARY.md`'s own named highest-risk property)
are exactly the places where adding a `tenant_id` dimension to every
call site would most compound audit surface, right where the project's
own docs already say scrutiny matters most. The already-supported
answer — running fully separate deployments per tenant (shared-nothing
at the infrastructure level) — requires zero code changes and inherits
every existing security property without adding a new cross-tenant-leak
risk class. If real in-app multi-tenancy is ever needed, it is a new
project, not a small addition.

> **UNVERIFIED (reconciliation 2026-09-21):** "confirmed again this session" is not a retrievable artifact. Would be verified by a run ID or commit plus the command used.

**V — Developer UX / SDK.** Confirmed again this session: no
general-purpose relying-party SDK exists. `broauth-cli` is dev-only,
in-process, never talks to the real server (see §1 above — sharper
finding than Phase 1's). `broauth-web` (WASM) only covers the OPAQUE
exchange for this project's own login page, not a general integration
surface. Every real integration today requires hand-rolling the exact
PKCE+DPoP dance this session's benchmark and the existing test suite
do manually. **Recommendation**: a minimal JS/TS relying-party SDK
(PKCE generation, redirect handling, code exchange, DPoP proof
generation) is a genuinely separate, moderate-effort project — not a
small addition, but not a redesign either; well-trodden shape, existing
OAuth/OIDC client libraries to model against. Worth prioritizing only
if external parties are expected to integrate against this issuer; not
a blocker for the "safe to run for ourselves" question the rest of this
audit answers.

## 7. Recommended-but-NOT-applied fixes (carried from Phase 1, still not applied)

Per explicit instruction, none of these were touched this session — for
the user to greenlight:

1. **Docker restart gotcha** (N/O): `docker compose up` alone can't
   restart an already-provisioned stack; `README.md`'s own quickstart
   tells a new operator to run exactly that. *Effort: small* — either
   fix `dkg-setup`'s idempotency check to exit 0 (not 1) when the
   issuer key already exists correctly, or update the top-level
   quickstart docs to lead with the `--no-deps` workaround. *Risk:
   low* — well-understood, already has a working, documented escape
   hatch.
2. **Stale Dockerfile healthcheck** (O): switch from `nc -z` to a real
   `GET /health` check; consider dropping `nc` from the runtime image
   afterward. *Effort: small. Risk: low.*
3. **No SBOM tooling** (P). *Effort: small-medium* (cargo-cyclonedx or
   similar, wire into CI). *Risk: low.*
4. **No reverse-proxy example** (S) — now higher-priority given §5:
   whatever the real fix for the rate-limit bucket key ends up being,
   it will likely need to specify exactly how a trusted proxy's
   forwarded-IP header is handled, so this and the rate-limit fix are
   naturally sequenced together, not independent. *Effort: small
   (docs/example config). Risk: low.*
5. **Doc staleness** (V): early planning docs read as current when
   they're not (`SYSTEM_ARCHITECTURE.md`, `SECURITY_REVIEW_CHECKLIST.md`
   confirmed directly). *Effort: small* (a banner/marker, not a
   rewrite). *Risk: low.*
6. **chacha20 yanked / 23 duplicate versions** (P, new this session):
   `cargo update -p chacha20` for the yank; the duplicates are `warn`-only
   by deliberate policy already in `deny.toml`, so no action is
   necessarily required, just a decision on whether 23 is tolerable
   going forward. *Effort: trivial for the yank. Risk: low* (no known
   CVE either way).

## GATES A-W

```
A  Protocol correctness              PASS      FACT: live full_oidc_e2e_live_docker, 8-step, independent JWKS verify.
B  OIDC/OAuth interoperability       PARTIAL   Unchanged from Phase 1 — no third-party client-library conformance run.
C  Real external web-app integration PASS      FACT: same live run as A, real containerized deployment.
D  Browser E2E (real containerized)  PASS      FACT: real Claude-in-Chrome flow this session, real code+state, HttpOnly confirmed live.
E  Authentication security           PASS      FACT: OPAQUE/TOTP/recovery live-verified; unchanged from Phase 1.
F  Authorization security            PASS      FACT: unchanged from Phase 1; one named residual gap (admin credential revocation window).
G  Claim provenance                  PASS      FACT: unchanged from Phase 1, spot-checked, not re-derived.
H  DPoP HTTP enforcement (live)      PASS      FACT: 7/7 negative cases live this session (byzantine+dpop suites re-run).
I  FROST/signer security             PASS      FACT: byzantine_signer_tests + e2e_real_processes live this session, 0 failures.
J  Key lifecycle & rotation          PASS      FIXED 2026-08-31 (later program) — both FROST-issuer-key and age-identity rotation now independently executed live; see docs/SECURITY_RELEASE_MATRIX.md / docs/DESIGN_DELTA.md item 116.
K  Recovery                          PASS      FACT: unchanged from Phase 1.
L  Backup/restore (real drill)       PASS      FACT: unchanged from Phase 1 (documented drill, not independently re-run this session either).
M  HA / failure testing              PARTIAL   Unchanged — mid_ceremony_failure_tests re-run live and passing; broader HA/Postgres-failover still untested.
N  DB / migrations / rolling upgrade PARTIAL   FACT: restart gotcha reproduced live a SECOND time this session, independently.
O  Docker/runtime image hardening    PASS      FACT: measured live this session (§2) — non-root, no toolchain, correct signal handling confirmed; stale healthcheck is the one carried, known, unfixed item.
P  Supply chain (advisories, SBOM)   PARTIAL   FACT: measured live this session (§3) — deny-policy clean but 24 real warnings surfaced, incl. a live yanked crate; no SBOM still.
Q  Performance / load                PARTIAL   FACT: real measured latency this session (§1); throughput/concurrency remains UNKNOWN.
R  Observability                     PASS      FACT: unchanged from Phase 1.
S  Reverse proxy / TLS / issuer URL  PASS      FIXED 2026-08-31 (later program) — a real nginx TLS-terminating reverse proxy now exists and was live-tested end to end (external correctness, forwarded-header spoofing, hostile inputs, cookie security, real browser OIDC flow); see docs/SECURITY_RELEASE_MATRIX.md / docs/DESIGN_DELTA.md item 117.
T  Abuse / rate limiting             PASS      FACT: fixed and live-verified this session (docs/DESIGN_DELTA.md item 111) — per-client-IP + global-ceiling buckets, 9 new tests (regression test reproduces the exact live exploit and proves it's closed), rebuilt container re-attacked with the same exploit shape: attacker still limited on their own budget, a genuinely different Docker-network peer succeeds right after. Was downgraded to BROKEN earlier this session (§5) after live-demonstrating the DoS; this supersedes that finding.
U  Multi-tenancy / isolation         NOT-IN-SCOPE  Recommendation given (§6): shared-nothing deployment is the answer, not in-app multi-tenancy.
V  Developer UX / SDK need           PARTIAL   Recommendation given (§6): real, separate, moderate-effort project if ever prioritized.
W  External audit (B5)               UNKNOWN/PENDING  Unchanged — cannot close internally, by design.
```

```
W External audit: PENDING — cannot close internally
DECISION: GO, pending only W (external audit)
```

**Correction, 2026-08-30 (machine-restart recovery pass):** this
section originally read `DECISION: NO-GO` with T listed as the one
hard blocker. That was accurate when written; it stopped being
accurate once T was fixed later the same session (§5 correction,
`docs/DESIGN_DELTA.md` item 111) and was never updated to match — the
GATES table above (which was updated at the time) and this section
disagreed until now. Independently re-verified during this recovery
pass, not just recalled: `git diff` confirmed the fix's code is real,
and a fresh `cargo test --workspace` reproduced its own claimed **124
passed, 0 failed, 6 ignored**. The fix is now committed (`7438636`)
and pushed to `origin/main`. Corrected below rather than silently
overwritten — the original blocker list is left intact as a record of
what blocked release at the time.

**Former blocker, now closed:**

1. ~~**T — global rate-limit bucket (§5).**~~ **CLOSED.** Was: trivial,
   free, unauthenticated, repeatable denial-of-service against
   login/registration/recovery/TOTP for every user of the deployment,
   live-demonstrated. Fixed with per-client-IP buckets + a global
   backstop ceiling and trusted-proxy `X-Forwarded-For` handling
   (`docs/DESIGN_DELTA.md` item 111), live-verified against the rebuilt
   container at the time, and re-verified via the full test suite
   during this recovery pass.

**Remaining blocker:**

2. **W — external audit, unchanged, expected, not new.** Cannot be
   closed by any code change; stays the standing, known,
   already-planned-for gate.

**Everything else** — the restart gotcha, stale healthcheck, missing
SBOM tooling, missing reverse-proxy example, doc staleness, the
yanked/duplicate dependency warnings, B/J/M/Q's remaining UNKNOWNs — is
real but not blocking: each is either already disclosed and accepted,
has a documented workaround, or is a capacity/interop question rather
than a live, exploitable defect. With T fixed, the gate is
**GO-with-named-accepted-gaps, pending only W** — the expected end
state per every prior revision of this project's own audit docs, now
reached.

---

**Second correction, 2026-08-31 (`/engineering:deploy-checklist` Phases
0–12, superseding the "GO pending only W" conclusion immediately above).**
That conclusion was accurate for what it tested. It does not survive a
much more thorough, 13-phase pass that ran real concurrent-load races
against the atomicity claims, live-tested quorum loss down to checking the
database directly (not just the HTTP response), drove a genuine
independent third-party OIDC client library against this server, and
applied one explicit rule uniformly that this document's own earlier
passes did not: **never round an UNKNOWN or a disclosed gap up to PASS
for the sake of a cleaner verdict.**

That pass found four real, unresolved High-severity items this document
never counted as blockers — DPoP `ath`/`Authorization`-header binding
missing (a live-demonstrated RFC 9449 MUST violation), restart
idempotency still broken (live-reproduced twice), key-rotation procedures
never independently executed, and reverse-proxy/TLS topology entirely
untested (not hypothetical — the actual production topology for any real
deployment). None of these are regressions; all four already existed and
are visible in this same document's own gates table above (rows B/J/N/S)
— they were previously classified PARTIAL/UNKNOWN and not escalated to
blocking status. This pass also fixed six real defects along the way
(non-atomic registration, DPoP `alg`/`htu` gaps, graceful shutdown, FROST
failure logging, `ISSUER_URL` validation — `docs/DESIGN_DELTA.md` item
112), so the system is measurably better than when this document's first
correction was written, even though the overall decision is stricter, not
looser.

**`docs/SECURITY_RELEASE_MATRIX.md` is now the canonical, current release
gate — read that document, not this section's own superseded table
above, for the current decision and evidence.** This document (`docs/PRODUCTION_READINESS.md`)
is preserved as a historical record of an earlier, real, honestly-reached
conclusion at the time it was written — not deleted, not silently
overwritten.

**Third correction, 2026-08-31 (later the same day as the second
correction above).** Of the four real High-severity items the second
correction named, two are now fixed and live-verified: DPoP
`ath`/`Authorization` binding (`docs/DESIGN_DELTA.md` #114) and restart
idempotency (`docs/DESIGN_DELTA.md` #115) were closed first; **key-rotation
procedures**, named directly above, are now also closed
(`docs/DESIGN_DELTA.md` #116) — both FROST-issuer-key and age-identity
rotation independently executed live against a real Docker deployment,
one real `kid`-collision code defect found and fixed, one real
documentation gap in the rotation procedure found and corrected, age-
identity rotation confirmed already correct. One item from the original
four remains open: reverse-proxy/TLS topology, still entirely untested.
`docs/SECURITY_RELEASE_MATRIX.md` remains the authoritative current gate
table — this paragraph exists only so this document's own narrative
doesn't go stale relative to it, per this program's own rule.

**Fourth correction, 2026-08-31 (last of this program's sessions).** The
one remaining item, reverse-proxy/TLS topology, is now also closed
(`docs/DESIGN_DELTA.md` #117) — a real nginx TLS-terminating proxy stood
up and tested end to end against a real Docker deployment: real external
HTTPS through the proxy to BroAuth, external issuer/discovery correctness,
forwarded-header spoofing rejected both via direct/untrusted access and
via the trusted proxy itself, hostile Host headers and oversized
headers/body handled safely, timeout behavior confirmed safe, no internal-
endpoint exposure, no credential/token leakage in logs, cookie security
confirmed at both the wire and real-browser level, and a real browser
completing the full OIDC flow through the proxy. One real defect was found
along the way and fixed: the actual production login page's own JavaScript
was missing the `Authorization`/`ath` header release blocker 1 added
(`docs/DESIGN_DELTA.md` #114) — silently breaking every real login, caught
only because this session drove a real browser through the flow rather
than trusting this project's own already-patched HTTP-client test files.

**Every internally-closeable blocker this program ever found is now
closed.** What remains, and only what remains, is the standing external-
audit gate — `docs/SECURITY_RELEASE_MATRIX.md`'s own rule, unchanged since
before this document existed: that gate is not closable internally, by
design, and no amount of further internal work changes that.

```
DECISION: NO-GO (see docs/SECURITY_RELEASE_MATRIX.md for the current, authoritative gate table and evidence)
```
