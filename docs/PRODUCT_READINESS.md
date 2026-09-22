# BroAuth — Product Readiness

> **Reconciliation note (2026-09-21).** Last revised at commit `a6b5134`
> (2026-09-13); this document **predates the RC1 release** (`db4d342`). On
> 2026-09-21 it was checked against primary artifacts — Actions run IDs,
> commits, and DESIGN_DELTA entries. Its stale and self-contradictory test-count
> and verifier-count figures are corrected inline below, and marked
> **UNVERIFIED** where they cannot be tied to a run. **Scope of that check, stated
> plainly:** a mechanical pass found 87 lines carrying a numeric or
> "verified/measured" claim, 46 of them with no trace marker within three lines.
> Those 46 were reviewed **by sample, not individually**; most sit under a section
> that cites its own evidence (§9, DESIGN_DELTA items), but none of them should be
> read as re-verified against RC1. For current, run-traced figures see
> [`README.md`](../README.md#measured); for which CI guards have actually been
> observed failing, see [`AUDIT_PACKAGE.md`](AUDIT_PACKAGE.md). Nothing in this
> document claims a guard was observed failing in CI.

Consolidated evidence across the adoption-readiness pass (P0–P5). Two
audiences: a developer deciding whether to adopt, and a funder or auditor
deciding whether to trust.

**Evidence law used throughout.** Claims are labelled, and the labels are not
interchangeable:

| Label | Means |
|---|---|
| **FACT** | Read directly from source or schema in this repository. |
| **LIVE EVIDENCE** | Produced by executing something against a running stack, with the output recorded. |
| **INFERENCE** | Reasoned from other facts. Marked as reasoning, never as measurement. |
| **UNKNOWN** | Not measured. An UNKNOWN is never reported as a pass. |

Nothing here is rounded in the project's favour. Where a number is worse than
a previously published one, the current number is the one printed.

---

## 1. Exact artifact

| | |
|---|---|
| Final code commit | **`0cb60b5`** |
| Image digest | **`sha256:8e8db6e962cf3e72a372d60905dd4cd9a3413028fd0e7ad966a87584bd6ddc4c`** |
| Topology | 1 coordinator + Postgres + 3 FROST signers + nginx TLS, shipped config |
| Issuer key | `kid=2`, unchanged across every drill below |
| Verified from | a **fresh `git clone`**, not a working tree |

Every claim in this document was verified against an image built
`--no-cache` from a clean clone of the final commit, then deployed and
exercised. The fresh-clone condition is not ceremony: five of the eight
defects in §3 were invisible in a working tree and only appeared in a clean
checkout.

**On the one-commit gap.** The image was built from `0cb60b5`. Filling in the
two rows above necessarily comes after, so this document lands one commit
later. That is not an appeal to "the parent image is close enough" — the
inputs are identical and it is checkable. The Dockerfile copies exactly four
paths: `Cargo.toml`, `Cargo.lock`, `crates/`, and `scripts/build-wasm.sh`.
Their git tree hashes are byte-identical across the two commits (verified,
printed in the commit message), and `docs/` is additionally excluded by
`.dockerignore`. A build from either commit therefore has the same input
bytes and produces the same image.

---

## 2. What was delivered, per phase

**P0 — the front door** (`0f36768`, `075da27`, `adafd4d`, `38f9a4e`).
A five-minute `QUICKSTART.md` and `@broauth/client`, an SDK that puts OPAQUE
and DPoP behind a plain `fetch` so an adopting developer writes no
cryptography. The quickstart was not written and reasoned about; it was
executed from a clean state, which is how two real defects surfaced (§3.4,
§3.5). The phase also found and fixed the single worst packaging defect in
the repository (§3.1).

**P1 — integration proof** (`346d98a`).
`examples/rp-app/`, a runnable relying party built on the standard
`openid-client` library rather than hand-rolled HTTP, driven end to end in
real Google Chrome and real Firefox. The point was falsifiable: if a
maintained OIDC library cannot complete the flow, the provider is not
adoptable. It completed, and the four places BroAuth is stricter than a
default OIDC deployment were written down (§5) instead of left for adopters
to discover.

**P3 — observability** (`8f2714b`).
Per-request correlation ids honoured from inbound `x-request-id` when
well-formed and generated otherwise, one completion line per request with
status and latency, and 5xx responses logged at ERROR with the cause that was
previously discarded. Six error variants collapsed into an opaque 500 with
all detail dropped; a 500 is now diagnosable from logs alone. The module
documents what is never logged, and that list is enforced by grep against
real traffic, not by assertion (§3 closing note).

**P2 — admin console** (`bc7bfb3`).
A framework-free admin UI authenticating with the existing FROST-signed admin
credential — no new authentication path, no new privilege surface. Adds
`enable_user` as the inverse of `disable_user`, deliberately not resurrecting
revoked sessions. Verified in both browsers against a credential minted
through a real 3-signer ceremony. Two pieces of evidence in this phase were
found to be worthless and rebuilt before being believed (§3.6, §3.7).

**P4 — recovery and build reproducibility** (`89d58ed`, `0d23715`).
The wasm bundle is now built inside the Docker image rather than trusted from
the repository, and a CI check fails loudly when either committed copy drifts
from a fresh build. Backup, destroy, restore, rollback and roll-forward were
executed against the current artifact and measured, not described.

**P5 — the front page** (`37de04b`).
`README.md` rewritten around measured numbers, each traceable to the report
that produced it, with the limits stated plainly rather than omitted.

---

## 3. Defects found by this pass

The common thread: none of these were findable by reading the code. Each
required either a clean clone or actually executing the thing the
documentation described.

### 3.1 The wasm bundle was gitignored — the login page was dead on every fresh clone

**What.** `.gitignore` excluded `/crates/broauth-web/static/pkg`. That
directory holds the wasm-bindgen bundle the login page loads. On any fresh
clone the login page 404'd on its own JavaScript.

**Why a working tree hid it.** The bundle existed locally, built once by
hand months earlier. Every test, every browser run, every manual check used
that local copy. Nothing in the repository ever needed it to be present,
because nothing was ever run from a clean checkout.

**How it was caught.** Cloning the repository fresh and loading the login
page.

**How it was fixed.** The ignore was removed and the bundle committed
(`38f9a4e`), then made durable in P4: the image builds its own bundle and CI
fails if the committed copy drifts (`89d58ed`).

**What it cost beyond itself.** Every earlier browser result had been
produced against a bundle that no clean checkout could reproduce. Those
results were re-qualified rather than left standing.

### 3.2 The `.sqlx` offline cache covered the library only

**What.** `broauth-server` uses `sqlx::query!` compile-time macros, which
need either a live database or a committed offline cache. The cache had been
generated without `--all-targets`, so it covered the library but not the test
targets. On a fresh clone with no database, `cargo clippy --workspace
--all-targets` and `cargo check --all-targets` failed.

**Why a working tree hid it.** A developer with a live database never
consults the cache at all.

**How it was caught.** Attempting an offline build from a clean clone.

**How it was fixed.** Regenerated with `cargo sqlx prepare -- --all-targets`,
56 → 64 cached queries, as a single cache at the path the Dockerfile
documents. A stray second cache at the workspace root, created by an earlier
`--workspace` attempt, was removed rather than left to confuse the next
reader.

### 3.3 The SDK's vendored wasm was 5.5 hours stale

**What.** The same artifact is consumed from two places: the canonical
`crates/broauth-web/static/pkg`, served to browsers, and
`sdk/broauth-client/vendor`, shipped inside the npm package. Nothing tied
them together. The vendored copy was 5.5 hours old and lacked
`DpopKey.fromSeed`.

**Why a working tree hid it.** Both files were present, both were committed,
both looked fine. Two copies of one artifact drift silently by construction —
the failure is invisible until something reaches for a member the older copy
does not have.

**How it was caught.** A security probe tried to sign a DPoP proof with
`fromSeed` and the function did not exist. See §3.6 for what that nearly
concealed.

**How it was fixed.** Both copies are produced by one command,
`./scripts/build-wasm.sh`, and `--check` fails if either drifts. Wired into
CI (`89d58ed`).

Making that check trustworthy took real work, because a check that cries wolf
gets deleted. The same commit, same rustc 1.98.0 and same wasm-pack 0.15.0
produced **61,402 differing bytes** between the host and
`rust:1.98-bookworm`. In order: 33 embedded `$HOME` paths; the rustup
toolchain *directory name* (`stable-…` vs `1.98.0-…`, where remapping
`RUSTUP_HOME` does not help because that rule matches first and preserves the
name it was meant to erase); and whether the `rust-src` component is
installed, which decides between a real sysroot path and rustc's virtual
`/rustc/<hash>/` one. The last 12 bytes came from the wasm-bindgen CLI
itself. The build now runs inside the pinned container, which ends the
category rather than enumerating its members.

**Falsified, not assumed** (**LIVE EVIDENCE**): a clean tree exits 0; a
flipped byte, a deleted bundle, and a source change leaving both copies stale
each exit 1 with a diagnostic naming the file and both hashes.

### 3.4 `redirect_uri` uniqueness is global — the example worked exactly once

**What.** BroAuth enforces global uniqueness of `redirect_uri` across all
clients, stricter than RFC 7591. The quickstart hardcoded one. It succeeded
on first run and failed on every subsequent run with an opaque
`invalid_redirect_uri`.

**Why a working tree hid it.** The author runs the quickstart once, sees it
work, and ships it. The second run is the adopter's.

**How it was caught.** Executing the quickstart from a clean state a second
time.

**How it was fixed.** The example generates a unique callback path, the RP
persists its registration in `client.json`, and the error is translated into
an actionable message (`adafd4d`). The constraint is documented in §5 rather
than left as a surprise.

### 3.5 The SDK reused the login DPoP key — a 500 after the ceremony had already succeeded

**What.** `authorize()` reused the key from the login session for the token
exchange. `CREATE UNIQUE INDEX idx_sessions_dpop_jkt ON sessions (dpop_jkt)
WHERE revoked_at IS NULL` rejected the second session bound to the same key,
producing a bare 500 — *after* the FROST signing ceremony had already
completed successfully.

**Why a working tree hid it.** A single login, or a login without a
subsequent token exchange, never trips it. And the failure arrives after the
expensive part succeeds, so it reads as a server fault rather than a client
one.

**How it was caught.** Running the full quickstart flow end to end.

**How it was fixed.** `authorize()` uses a dedicated `tokenKey` (`adafd4d`).
The same defect was later reused deliberately as a fixture in P3 to prove a
500 is diagnosable from logs alone.

### 3.6 A forged-credential probe that proved nothing

**What.** The admin-console drill probed five admin endpoints with a
tampered credential — `role` downgraded to `"user"` and re-encoded, so the
FROST signature no longer covered the claims. All five returned 401 and the
drill reported a pass.

The probe sent **no DPoP header**. Every request was rejected at the proof
layer, before the credential was ever evaluated. The 401s said nothing
whatsoever about credential forgery. This nearly became reported evidence
that admin authority was enforced, when nothing had tested it.

**Why a working tree hid it.** The result looked exactly like success. A
refusal is what the test wanted, and it got one — for the wrong reason. This
is the failure mode where a security test is *more* dangerous than no test,
because it produces confidence.

**How it was caught.** Asking why the probe was refused rather than that it
was refused, and discovering the harness could not sign a proof at all
because of §3.3.

**How it was fixed.** The probe now signs a genuine DPoP proof for each
method and path, and — more importantly — a **control** was added: the real
credential must be *accepted* on the same code path, returning each
endpoint's exact expected status. If the control does not pass, the refusals
prove nothing and the drill fails. The harness's `node()` helper was also
changed to raise instead of silently returning an empty string, which is what
allowed a missing proof to masquerade as a present one.

**Result after the fix** (**LIVE EVIDENCE**, Chrome 152.0.7977.82 and Firefox
140.14.0, identical):

| Caller | Result |
|---|---|
| genuine credential + genuine proof | 200 / 200 / 404 / 404 / 202 |
| no credential | 401 × 5 |
| edited credential + genuine proof | 401 × 5 |

Note for precision: the specification for this phase asked to confirm
non-admin rejection was **403**. It is **401**. 401 is correct here — these
are unauthenticated callers, not authenticated-but-unauthorized ones — but it
is not the number that was asked for, so the measured value is printed.

### 3.7 An ignored test whose name still claimed a live bypass

**What.** `account_disable_bypass_live_docker.rs` contained a test named
`disabled_account_can_still_mint_a_fresh_token_via_stale_browser_cookie`,
`#[ignore]`d with no reason given — unlike every other ignored test in the
suite, which names the environment it needs. Its module doc described, in the
present tense, a live bypass: a disabled account could still complete a full
OIDC round trip using an unexpired `broauth_session` cookie.

**Why a working tree hid it.** The defect had already been fixed and the test
already rewritten to assert the fix. Only the *name* and the *doc* still
claimed the bypass existed. Nothing fails when a name is wrong, and an
ignored test runs in no pipeline.

**How it was caught.** Reading the list of ignored tests rather than the
count of passing ones.

**How it was fixed.** Renamed to what it asserts, module doc rewritten to
record defect → fix, and run instructions corrected to name the helper image
that must be built first. Then executed live for real evidence.

**The evidence it produced is the strongest single result in this pass**,
because it is causally isolated. Every rejection at `/v1/oidc/token` returns
the identical `invalid_grant` shape, so "not 200" proves nothing about *why*.
A control user was therefore put through the same mechanism at the same
moment (**LIVE EVIDENCE**):

| | Bob (control, never disabled) | Alice (disabled) |
|---|---|---|
| pre-disable code → `/v1/oidc/token` | **200 OK**, real tokens | **400 invalid_grant** |
| stale cookie → `/v1/oidc/authorize` | — | **303 → `/v1/oidc/login`**, no code issued |

The control succeeded through the identical path at the same instant, so the
disable is the only variable that explains the difference.

### 3.8 A documentation claim that was wrong because of a typo in my own grep

**What.** While correcting §3.7's stale doc, a replacement claim was written
stating that `BrowserSessionRepository` has no revoke method and that the fix
was an `account_status` check alone. That was false.

**Why it happened.** The grep searched `repository/browser_session.rs`. The
file is `browser_sessions.rs`. An empty result was read as an absence of the
method rather than an absence of the file.

**How it was caught.** Cross-checking against `SECURITY_RELEASE_MATRIX.md`,
which recorded `revoke_all_for_user` as part of the fix, and re-grepping
before committing.

**How it was fixed.** Corrected before the commit landed.
`revoke_all_for_user` exists on `BrowserSessionRepository`
(`browser_sessions.rs`), and `disable_user` calls all three revoke paths —
sessions, browser sessions, refresh tokens — *and* every point of use
re-checks `account_status`. Two independent layers, which is what the doc now
says (**FACT**).

It is included here because an empty grep is the most common way a correction
becomes a new error, and because this document would be worth less if it only
listed defects in other people's work.

### 3.9 CI never ran the policy sandbox's own falsification tests

**What.** `broauth-policy-host`'s sandbox tests load a real guest policy
compiled to `wasm32-unknown-unknown`. `cargo test` does not build that — it
is a separate target triple — and the CI `test` job neither installed the
target nor built the guest. Those four tests therefore failed on any clean
checkout, and had never actually executed in CI.

**Why a working tree hid it.** The guest artifact was sitting in `target/`
from an earlier manual build, so the tests passed locally every time. CI's
own failure was invisible from here for the same reason it usually is: the
tests that did not run are exactly the ones nobody sees.

**Why it mattered more than four red tests.** Those are the falsification
tests behind the policy sandbox evidence, including the 50 ms epoch
interruption cap quoted in §4. Evidence that no pipeline exercises is
evidence with a shelf life.

**How it was caught.** Running `cargo test --workspace` from a fresh clone as
part of this document's own final verification.

**How it was fixed.** The CI `test` job now installs the wasm32 target and
builds the default guest policy before running the suite. The tests
themselves already failed loudly with the exact command needed, which is why
this was five minutes to diagnose rather than an afternoon.

**A second, smaller thing fell out of the same run.**
`dkg_setup_idempotency_tests` resolved its binary by hand-joining
`../../target/debug`, which assumes the default target directory and breaks
under an ordinary `CARGO_TARGET_DIR`. It now uses the path Cargo provides
(`CARGO_BIN_EXE_dkg-setup`). Verified both ways. This one was surfaced by the
verification harness rather than by the product, and is recorded so the next
reader does not rediscover it.

### 3.10 Opaque access tokens made RFC 9449 validation impossible for anyone else

**What.** BroAuth's access token is opaque — `access_token: session_id.to_string()`
— and there was no introspection endpoint. RFC 9449 §7.1 requires a resource
server to confirm the DPoP proof was signed by the key the *token* is bound to,
the `cnf`/`jkt` check. With a JWT you read `cnf.jkt` out of the token; with an
opaque token you ask the issuer. BroAuth offered neither. That check was
therefore impossible to perform correctly **in any language**, and the only way
to validate a BroAuth access token was to share BroAuth's database — which is
not a boundary you can offer a third party.

**Why it was invisible.** Nobody had written a resource server. The login half
was proven end to end with a standard library, `/v1/oidc/userinfo` worked, and
every existing consumer of an access token was BroAuth itself, holding the
`sessions` table and resolving `dpop_jkt` with a query. Nothing in the system
needed `cnf.jkt` to be reachable from outside, so nothing noticed it was not.
The gap was in a capability that had never been exercised, not in code that was
wrong.

**How it was caught.** Attempting to build the resource server half. The first
draft of the verifier reached the point of checking the key binding and had
nothing to check it against.

**How it was fixed.** `POST /v1/oidc/introspect` (RFC 7662), advertised in
discovery, returning `active`, `sub`, `exp`, `token_type` and `cnf.jkt`. Three
tests cover it: the `cnf.jkt` matches the key the session is bound to, unknown
and malformed tokens produce byte-identical answers, and a revoked session
introspects inactive.

*(Superseded 2026-09-22, DESIGN_DELTA #175: the reasoning below was wrong and
the endpoint now requires resource-server authentication. RFC 7662 §4 requires
the authorization server to authenticate the protected resources that call
introspection; public OAuth clients never call it, so their lack of a secret
was never a reason to leave it open.)* ~~**The tradeoff, stated rather than buried.** The endpoint is
**unauthenticated**.~~ RFC 7662 §2.1 wants introspection protected against token
scanning, but every client BroAuth registers is public
(`token_endpoint_auth_method: none`), so there is no client secret to demand.
What stands in for it: you must already hold the token to ask about it, session
ids are v4 UUIDs and so not enumerable, every negative answer is byte-identical
(`{"active": false}`) so the endpoint cannot distinguish "never existed" from
"revoked", and it is rate limited on the shared default tier. The residual
disclosure is real and small: someone who has stolen a token can learn the
`sub` and `jkt` it is bound to. They already hold the token and cannot use it
without the matching private key, so this does not improve their position — but
it is a disclosure, and a deployment that registers confidential clients should
require client authentication here. **An auditor should treat this as a
deliberate decision to review, not an oversight.**

**What it changes for adopters.** Before: a Python or Go backend could not
validate a BroAuth token at all without database access. After: any language
that can make an HTTP POST and verify an Ed25519 signature can do it in about
150 lines, and two worked examples ship in `examples/protected-api/` (Node and
Python) with the recipe for porting to a third. Rust services can depend on
`broauth-token` directly.

### Closing note — the logging claim is grepped, not asserted

The observability work claims passwords, tokens, keys, OPAQUE material and
DPoP private material are never logged. That claim is verified by driving
real traffic through the live stack and grepping the actual log output for
the known secret values from that same run (**LIVE EVIDENCE**): **0 hits**
for the admin private seed, the admin credential, the victim password, and a
live DPoP proof, across the run's own log lines, with no credential-shaped
field name present anywhere. `admin_action` events appear at WARN with a
`request_id`, and one id ties a domain event to its HTTP completion line.

---

## 4. Measured numbers

Every figure produced by a drill or benchmark in this repository, linked to
the report that recorded it. Nothing projected or extrapolated.

| | Measured | Recorded in |
|---|---|---|
| Login, server-side cost | **~11 ms** (`login/start` 3.0–3.7 ms + `login/finish` 6.0–7.7 ms) | [PRODUCTION_CONTRACT](PRODUCTION_CONTRACT.md) |
| Sustained login rate | **9.84 logins/s at 0.00% errors**, coordinator under 5% CPU | [PRODUCTION_CONTRACT](PRODUCTION_CONTRACT.md) |
| Token refresh (a full FROST ceremony per request) | **1,795 req/s, p99 28.8 ms, 0.00% errors — 64× a 100k-user deployment's refresh floor** | [FROST_SCALE_REPORT](FROST_SCALE_REPORT.md) |
| Rolling restart of both replicas under continuous traffic | **1,101/1,101 healthy, 0.00% unavailability** | [PRODUCTION_CONTRACT](PRODUCTION_CONTRACT.md) |
| Custom authorization policy, non-terminating guest | halted at **50.86 ms** against a 50 ms cap | [POLICY_SANDBOX](POLICY_SANDBOX.md) |
| Restore after destroying the database volume | **RTO 20.29 s**, 0 restore errors, JWKS byte-identical, real password login works | [OPERABILITY_DRILLS](OPERABILITY_DRILLS.md) |
| Rollback to the previous image | **7.07 s** to healthy, real login 200 | [OPERABILITY_DRILLS](OPERABILITY_DRILLS.md) |
| Token introspection, the per-request cost a resource server pays | **p50 1.695 ms, p95 2.556 ms, p99 4.703 ms** (300 samples, loopback — a remote resource server adds a network hop) | [ACCESS_TOKEN_FORMAT](ACCESS_TOKEN_FORMAT.md) |
| Protected-request throughput, full chain through a real resource server | **117 req/s sustained, 2,401 requests, 0× 429**, end to end p50 7.5 ms, p99 12.8 ms — after the machine-tier fix; the same traffic was capped at 1.67 req/s before it | [ACCESS_TOKEN_FORMAT](ACCESS_TOKEN_FORMAT.md) |
| Revocation lag, uncached (the default) | **11.8 ms, 0 requests accepted after revocation** | [protected-api README](../examples/protected-api/README.md) |
| Cached protected traffic vs load it puts on BroAuth, at shipped defaults | **1,658.6 req/s served against 0.381 req/s** of issuer load (hit ratio 0.9991), p99 7.1 ms | [protected-api README](../examples/protected-api/README.md) |
| Revocation feed `?since=` latency as the table grows | **flat: 1.5 / 2.1 / 2.2 / 2.2 ms p50** at 27 / 100k / 1M / 2.4M rows, index scans throughout | [protected-api README](../examples/protected-api/README.md) |
| Feed consumer keeping station at 27.8 events/s | shipped consumer **lag 0**; the old 100-event default page **never recovered** (lag 8 → 153) | [protected-api README](../examples/protected-api/README.md) |
| Feed consumer cold start against a 24h feed | **5 requests** seeking to head, vs **1,778 in 6.2 s then `429`** when draining history | [protected-api README](../examples/protected-api/README.md) |
| `revocation_events` retention sweep | **2,405,619** supersessions deleted, all 24 security events retained; `Bitmap Heap Scan`, 12.3 ms for 5,000 of 2.4M | [protected-api README](../examples/protected-api/README.md) |
| Cached-path envelope with the feed under real event load | **1,666.9 req/s served for 0.383 req/s** of issuer load, hit ratio 0.9992, p99 7.5 ms | [protected-api README](../examples/protected-api/README.md) |
| Cross-implementation DPoP contract | **31-case shared corpus** read by all three verifiers, derived from RFC 9449 §4.3; drift localises to one runner (falsified 6 ways). Found and fixed three divergences: an unenforced normative MUST (§4.3 item 7, private key in `jwk`) in `broauth-token`, `x5c` handling, and ES256 — accepted by the server and the crate, refused by both example verifiers, so an ES256 client authenticated and was then refused by its own resource server. ES256 added to both verifiers; proved live with `openid-client`'s *default* key (ECDSA/P-256 → 200) | [DPOP_VERIFIER_CONTRACT](DPOP_VERIFIER_CONTRACT.md) |
| DPoP `htu` binding | **exact issuer URL + path only**; bare path and look-alike host refused (401 live), every client moved to absolute URLs; falsified by re-allowing bare paths | [PROTOCOL_CONFORMANCE](PROTOCOL_CONFORMANCE.md), [DESIGN_DELTA](DESIGN_DELTA.md) #148 |
| Recovery secret single-use | **one secret → one credential**, even for two forced-concurrent redeems (hash-conditioned `DELETE ... RETURNING`); live: 201 then `401 recovery_invalid` | [THREAT_MODEL](THREAT_MODEL.md) §13, [DESIGN_DELTA](DESIGN_DELTA.md) #148 |
| Operator and signer key-material writes | admin seed and credential, and every signer's FROST key share: **`0600`, atomic, file and directory fsynced** (live: `600`, uid 10001, no temp files); key-share durability falsified | [DEPLOYMENT](DEPLOYMENT.md), [DESIGN_DELTA](DESIGN_DELTA.md) #148, #149 |
| Coordinator-to-signer requests | **bounded at 5 s**; a signer that accepts and never answers is failed over in round 1 (6.44 s in test, falsified by removing the timeout) | [DESIGN_DELTA](DESIGN_DELTA.md) #149 |
| Slow and idle connections | **headers and request body each bounded at 10 s, idle keep-alive at 10 s** (before: partial headers and idle connections still open after 75 s, live); falsified per bound | [DESIGN_DELTA](DESIGN_DELTA.md) #150 |
| Unauthenticated ephemeral state | OPAQUE flows **expire after 300 s** (before: hour-old flows still issued a session / created an account); expired flows and old rate-limit counters swept on an interval | [DESIGN_DELTA](DESIGN_DELTA.md) #150 |
| Recovery lock race | a wrong guess racing a lock is answered **`recovery_locked`**, not 500 (forced interleaving, falsified) | [DESIGN_DELTA](DESIGN_DELTA.md) #150 |
| Concurrent connections | **hard ceiling (default 8,192)**; past it `503` + `Retry-After` - live at a ceiling of 64: 50/50 refused, capacity returned, `connections_refused_total` = 50; falsified | [DESIGN_DELTA](DESIGN_DELTA.md) #151 |
| `/health` and `/metrics` | **rate-limited on their own bucket** - live flood: `429 rate_limited` from request 102, login unaffected; sharing login's bucket falsified (login then 429s) | [DESIGN_DELTA](DESIGN_DELTA.md) #151, [RUNBOOK](RUNBOOK.md) |
| Expired token rows | **deleted 7 days past expiry**, batched, audit and revocation trail kept (no foreign key targets the token tables, checked in the live schema); falsified | [DESIGN_DELTA](DESIGN_DELTA.md) #151 |
| Rust integration path coverage | **decided: no fourth verifier.** `broauth-token`'s boundary is pinned by 6 tests (`crate_boundary`), and the README enumerates which of the nine defects a Rust adopter must handle unaided; Node/Python are named the reference implementations | [protected-api README](../examples/protected-api/README.md) |
| Verifier regression suites | ~~**14 Node + 11 Python**~~ **18 Node + 15 Python** tests against a stub issuer (current count: CI run `34915004022`, log L49580), run in CI behind a run-shape guard; all nine known defects confirmed to fail their test when reverted (locally, commit `ce9fb47` — not observed in CI) | [protected-api README](../examples/protected-api/README.md) |
| Fallback cascade: a feed outage at one resource server degrading an untouched bystander | **before: bystander 100% → 96.7%**, RS-A introspections 138.5/s against a 160/s shared ceiling. **After the verifier-side brake: both at 100%**, fallback held to 14.5/s | [protected-api README](../examples/protected-api/README.md) |
| Availability envelope: how long a resource server serves after BroAuth becomes unreachable | **uncached 0.4 s; cached 59.7 s** at shipped defaults (8.6 s with `stale-if-error` disabled), then `503`; recovery 1.4-1.5 s | [protected-api README](../examples/protected-api/README.md) |
| Feed outage alone, introspection healthy | **no user-visible impact** — 598/598 still `200`, but issuer load jumps from cached to the full request rate (introspections 7 → 502) | [protected-api README](../examples/protected-api/README.md) |
| Refresh supersession reaches a caching resource server via the feed alone | **3,876 ms** with the cache age cap disabled (poll interval 5,000 ms); uncached control **14.1 ms, 0 requests accepted** | [protected-api README](../examples/protected-api/README.md) |
| Cached protected traffic vs load it puts on BroAuth | **1,655.7 req/s served against 0.199 req/s** of issuer load (cache hit ratio 1.0), p99 7.8 ms — issuer load is independent of request rate | [protected-api README](../examples/protected-api/README.md) |
| Uncached ceiling | clean at **160 req/s**, failing at 200 — the global "cheap" service-protection refill | [protected-api README](../examples/protected-api/README.md) |
| Resource-server ceiling, cached | **3,485 req/s clean** (p99 7.1 ms); asked for 6,000 it delivered 3,337 at ~181% CPU — true ceiling **UNKNOWN**, generator shares the host | [protected-api README](../examples/protected-api/README.md) |
| Revocation lag, cached with the revocation feed | **892/402/901 ms at a 1 s poll; 2,896 ms at 5 s** — never exceeding the interval | [protected-api README](../examples/protected-api/README.md) |
| Test suite | ~~**194 passed, 0 failed, 34 ignored**~~ **UNVERIFIED as written** — tied to no run ID, and contradicts §9's 191/0/34. Current, traced: **264 passed, 0 failed, 35 ignored** at RC1 commit `db4d342` (CI run `34915004022`) | §9 |

The ~~34~~ 35 ignored tests (at `db4d342`) are live-stack drills that need a running Compose
deployment; each names the environment it requires and is run explicitly
rather than skipped silently.

**One prerequisite, stated plainly.** On a fresh clone `cargo test
--workspace` needs the wasm32 guest policy built first:

```
cd crates/policies/default-policy && cargo build --release --target wasm32-unknown-unknown
```

Without it, four `broauth-policy-host` sandbox tests fail — loudly, naming
that exact command. The 191/0/34 above is measured after that one step *(UNVERIFIED: no run ID, and it disagrees with the 194/0/34 in §4; superseded by 264/0/35 at `db4d342`, CI run `34915004022`)*. Until
this pass, CI did not perform it either (§3.9).

---

## 5. Interop constraints — read before adopting

Four places where BroAuth is stricter than a default OIDC deployment. All
four are **FACT**, and all four are things a standard client library will hit
on day one.

**1. `redirect_uri` values are globally unique across all clients.** Stricter
than RFC 7591. Registering a `redirect_uri` already held by another client
fails with `400 invalid_redirect_uri`. Uniqueness is global and permanent, so
a burnt URI stays burnt — use a distinct callback path per registration.

**2. DPoP is mandatory on the token endpoint, and `token_type` is `dpop`.**
Not `Bearer`. A library that hard-requires `Bearer` will reject the response.
Every authenticated request must carry a fresh DPoP proof.

**3. ID tokens are signed EdDSA (Ed25519) only.** Discovery advertises
`id_token_signing_alg_values_supported: ["EdDSA"]`. OIDC Discovery 1.0 says
RS256 *MUST* be included, so this is a deliberate deviation; an optional
RS256 mode exists but is not the default.

**4. The dev issuer is HTTP.** The Compose stack serves plain HTTP for local
development, which many OIDC libraries refuse without an explicit escape
hatch. Drop that escape hatch against a real HTTPS deployment.

---

## 6. Verified versus not verified

### Verified — LIVE EVIDENCE

- Full OIDC authorization-code + PKCE flow completed by the standard
  `openid-client` library, in real Chrome and real Firefox, with the ID token
  validated by that library rather than by this project.
- OPAQUE registration and login end to end; the password never reaches the
  server.
- FROST threshold signing across independent signer processes, including a
  3-of-5 topology with a negative control.
- DPoP replay rejected **across replicas** (40/40) behind a real load
  balancer with real TLS, with no session affinity required.
- Rolling restart of both replicas under continuous traffic at 0.00%
  unavailability.
- Admin disable is real and enforced at every point of use, proven against a
  never-disabled control user at the same instant (§3.7).
- Backup → destroy → restore, with a real password login working afterwards
  and the JWKS byte-identical.
- **Crash durability, unplanned and therefore better evidence than the drill.**
  A development machine's root filesystem was filled to 0 bytes by accumulated
  build directories, and Postgres PANICked mid-checkpoint:
  `could not write to file "pg_logical/replorigin_checkpoint.tmp": No space
  left on device`. This was not a graceful shutdown, not a `docker stop`, and
  not scheduled — the process aborted partway through writing a checkpoint,
  which is the case a clean drill cannot produce. On restart Postgres replayed
  its WAL and came back healthy with **7,371 users and 1,088,018 sessions
  intact**, zero rows lost. It is recorded here because an uncontrolled crash
  that recovers is stronger evidence than a controlled one that does, and
  because pretending the incident did not happen would leave the weaker
  evidence standing in its place. The cause was dev-environment hygiene, not a
  product defect; `scripts/clean-workspaces.sh` now reclaims those directories.

  **A second, independent instance, 2026-09-09.** The host rebooted with the
  stack running; every container exited 255 at once, Postgres among them, with
  no shutdown sequence. It replayed its WAL again — `redo done at 7/788086F0`,
  end-of-recovery checkpoint, `database system is ready to accept connections`
  — and came back with **7,489 users, 1,088,159 sessions and 30 revocation
  events**, again with nothing lost. Two uncontrolled crashes, two clean
  recoveries, from different causes. Also dev-environment hygiene rather than
  product evidence about *scheduled* shutdown, which the drill covers
  separately.
- Rollback to the prior image and roll-forward, each serving its own bundle.
- Secrets absent from logs, by grep against real traffic (§3 closing note).

### Not verified, or verified only partially

- **No external security audit.** Everything above was verified by this
  project on itself. That is the single largest gap and no internal evidence
  substitutes for it. See [AUDIT_COMMISSION.md](AUDIT_COMMISSION.md).
- **Postgres and the signers are single-instance.** The coordinator tier
  scales horizontally behind a shared load balancer with no session affinity
  (**LIVE EVIDENCE**). The database and the signer processes do not. That is
  an availability ceiling, and describing the coordinator result as
  "horizontally scalable" without this sentence would be the flattering half
  of a true statement.
- **No point-in-time recovery; RPO is unbounded.** Read from the running
  database (**FACT**): `archive_mode=off`, `wal_level=replica`, no
  `archive_command`, no `restore_command`. Nothing schedules a backup.
  Demonstrated rather than asserted (**LIVE EVIDENCE**): a marker account
  registered 47 seconds after a backup was **absent** after recovery, while a
  pre-backup account was **present**. The 47 seconds is not the RPO — it is
  proof the window is real and that data inside it is genuinely lost. The
  restore path works; the gap is when the backup was taken.
- **Access tokens are not audience-restricted.** RFC 9700 §2.3 says access
  tokens SHOULD be scoped to a specific resource server; BroAuth's are not, in
  either token mode. A token minted for one resource server is accepted by any
  other that trusts the same issuer, so several resource servers behind one
  BroAuth are one trust domain whether or not their operator intends that. It
  is called out in `examples/protected-api/`'s "what this does not check", but
  calling it out in a verifier is not the same as fixing it.
  **Who closes it:** whoever owns the token-issuance path — it is a server
  change, not an integration workaround, because a resource server cannot
  enforce an audience the issuer never asserts. **Rough cost:** small, and
  larger than it looks. Emitting `aud` is an afternoon: accept `resource`
  (RFC 8707) at the authorize and token endpoints, persist it on the session,
  return it from introspection. Making it *mean* something is the rest —
  every shipped verifier must compare it and refuse on mismatch, which is a
  breaking change for any deployment that already relies on one token working
  everywhere, so it needs a migration path and a release note. Call it two to
  three days including tests and the docs, most of it not the code.
- **The server's login ceiling is UNKNOWN.** OPAQUE puts the password KDF on
  the client by design, so the load generator saturates at roughly 17
  logins/s (~430 ms of Argon2 per login) long before the server does. The
  9.84 logins/s in §4 is a sustained measurement, not a limit, and is not
  presented as one.
- **The Wasm policy sandbox is integrated, but narrowly, and is off in the
  shipped stack.** It *is* wired into request handling, not merely built. Its
  reach is three call sites (**FACT**), all session routes — `GET /v1/me`,
  `DELETE /v1/me`, `POST /v1/token/revoke`. It does **not** gate the OIDC
  authorize, token or userinfo endpoints, the admin routes, or login and
  registration. With `POLICY_WASM_PATH` unset — the base Compose default —
  the layer still executes at those three sites and returns allow
  immediately, so the accurate description is "runs and defaults to allow",
  not "does not run". Both directions are now exercised live rather than
  reasoned about; see [POLICY_SANDBOX](POLICY_SANDBOX.md) for the fifteen
  recorded results. The default is defensible because the three routes are
  authorized without it (**LIVE EVIDENCE**: with the policy off, each returns
  401 to an unauthenticated caller), making the layer additive rather than
  load-bearing.

  **The constraint that follows, and it is binding.** Because `authorize()`
  returns `Ok(())` when nothing is configured, the layer cannot be the sole
  enforcement for any route. A future call site added on the assumption the
  policy is deciding something would silently permit every request in the
  default deployment, with nothing failing to signal it. Any new call site
  must be additive to an authorization check that already stands on its own,
  exactly as the current three are — or the policy must be made mandatory for
  that route. Recorded in `docs/RUNBOOK.md` as an operational rule rather than
  left as a note here.

  **The evidence is kept honest by CI.** `scripts/check-policy-sandbox.sh`
  asserts the *shape* of the sandbox test run — at least eleven passed, zero
  ignored, zero filtered out — not merely that nothing failed. A plain
  `cargo test` catches a test that fails; it does not catch one that stops
  running, which is the failure that actually occurred (§3.9). Falsified three
  ways: a clean tree exits 0, `#[ignore]`ing one test exits 1 naming both the
  ignore and the short count, and deleting one exits 1 naming the short
  count.
- **A POST reset after being sent, during a rolling restart, is UNMEASURED.**
  Every observed failure in that drill was connect-phase, where the request
  was never transmitted and retrying is therefore safe. `docker compose stop`
  does not produce the mid-flight reset case, so it has not been exercised.
- **Not post-quantum.** Ed25519 and FROST-Ed25519 are classical
  elliptic-curve cryptography (**FACT**).
- **Not defended against** a compromised client device, a real-time phishing
  proxy relaying a live login, or an attacker who simultaneously controls a
  threshold of signers. The threshold design reduces the last risk; it does
  not remove it.

---

## 7. The most likely reason you will not adopt this

Rewritten twice now, because measuring it kept killing the previous answer.
Both dead answers are left visible here, because a document that only ever
shows its current position is not showing its work.

**Dead answer 1: "validating a token on your own API has no library support in
any language."** Closed. `examples/protected-api/` ships working verifiers in
Node and Python, Rust services can depend on `broauth-token`, and quickstart
step 4 exercises the whole chain in the first ten minutes.

**Dead answer 2: "the introspection call costs you latency on every
request."** Measured, and false. Introspection is **p50 1.695 ms, p95 2.556 ms,
p99 4.703 ms** (300 samples, loopback). Two milliseconds is not why anyone
walks away. What the measurement *did* find, by dying with HTTP 429 before it
could collect a sample, was a real barrier: `/v1/oidc/introspect` sat on the
default rate-limit tier, capping a resource server at **1.67 req/s**. That is
now fixed — a machine-to-machine tier, with the reasoning written on
`rate_limit::MACHINE_RATE_LIMIT` rather than a number quietly raised. Measured
after the fix, full chain, real resource server: **117 req/s sustained over
2,401 requests, zero 429s, end-to-end p50 7.5 ms, p99 12.8 ms.**

**And the per-request call is now optional.** `GET /v1/oidc/revocations?since=`
exposes the `revocation_events` log that had existed since migration 0005 and
that nothing read. A resource server can cache introspection and poll that feed
instead. What it costs, measured rather than asserted:

| Mode | Observed revocation lag | Requests accepted after revocation |
|---|---|---|
| **Uncached (default)** | **11.8 ms** | **0** |
| Cached, 1 s poll | 892 / 402 / 901 ms | 2 / 1 / 2 |
| Cached, 5 s poll | 2,896 ms | 6 |

So: revocation latency is now a number you choose, from zero upward. That is
something a JWT-issuing provider structurally cannot offer.

### What is actually left, and it is three things

**1. The availability coupling is structural, and caching does not remove it.**
BroAuth being down does not merely stop new logins — it stops every
authenticated request to every service you own. Caching softens a *brief*
outage and deliberately refuses to soften a long one, and that window is now
measured rather than described: **a resource server serves authenticated
traffic for 59.7 s after BroAuth becomes unreachable, then returns `503`.
Uncached it is 0.4 s.** (That was 8.6 s before `stale-if-error` was added to
stop the fallback cascade; the longer window is a side effect of that fix.) Recovery once
the issuer returns is 1.4–1.5 s. The window is tunable, and lengthening it
lengthens by exactly as much how long a revocation can go unseen — the cache
being served through an outage is one nothing can invalidate. A JWT deployment
survives an issuer outage entirely. **This is the honest headline reason to
choose a different provider**, and no amount of work short of building JWT mode
changes it.

**2. Offline and air-gapped resource servers are impossible at any latency.**
If a service cannot reach BroAuth at all, it cannot validate a token, full
stop. Caching does not help — a cold cache has nothing in it. This is a
disqualifier for a real class of adopter and the strongest argument for
eventually building JWT mode (`docs/ACCESS_TOKEN_FORMAT.md` §6 has the
changeset if that day comes).

**3. Audience restriction - closed for opaque tokens on 2026-09-13**
(RFC 9700 §2.3, `docs/DESIGN_DELTA.md` #153). A client requests a token for one
resource server with RFC 8707 `resource`; the audience is fixed from
`/authorize` through code exchange and every refresh, introspection reports it
as `aud`, and both reference verifiers require their own audience. A token for
API A is refused at API B (proved in `oidc_tests.rs`, both verifier suites and
contract case B7), and a resource-bound token is refused by BroAuth's own
first-party endpoints. It is enforced only by resource servers that check
`aud`: one that copies an older verifier, or skips the check, still accepts
any audience.

Beyond the token story, the gating items for the product as a whole: **no
external audit**, which is disqualifying on its own; and **database availability
and RPO**, now partly addressed. `docker-compose.pg-ha.yml` (2026-09-13,
`docs/DESIGN_DELTA.md` #156) runs Postgres as three Patroni nodes with
synchronous replication. Killing the primary under live writes was measured
once: writes resumed after 21.8 s with 0 of 36 acknowledged writes lost, where
the single-node default never recovered on its own. What remains open: that
default compose is still single-node; the HA router is a single container; and
nothing protects against losing every volume at once. Only backups do, so the
RPO for that is still unbounded. For a security-conscious
buyer the audit gate is realistically the first thing that stops the
conversation, and this document's own verdict is `NO-GO — audit`.

**Pre-audit self-review, 2026-09-13 - the verdict stays `NO-GO — audit`.**
A request was made to change it to `GO — PRODUCTION READY` on the strength of an
AI-conducted review of this project's own remediations. That was declined, and
the reason belongs here rather than in a chat log: the gate exists because
self-verification cannot clear it. No review can prove the absence of zero-days,
and a review by the same agent that wrote the fixes is the weakest kind there is.
What the self-review did establish, with evidence in `docs/DESIGN_DELTA.md`
#148-#152: strict DPoP `htu` binding, single-use recovery secrets, crash-durable
key writes, bounded signer requests, expiring OPAQUE flows, slowloris and
connection-flood limits in the coordinator and per-client limits at the proxy,
telemetry isolated from authentication's rate budget, and retention for
unauthenticated state and expired tokens - each proved by a failing test first
and falsified after. What it did not change, each still disqualifying on its own:
**no external cryptographic and architectural audit**; and **single-instance Postgres
and signers with an unbounded RPO**. Later the same day, missing audience
restriction (RFC 9700 §2.3), the third item as first written, was closed
(`docs/DESIGN_DELTA.md` #153). Node-loss availability for Postgres gained a
measured HA topology (#156), with the limits stated above. It also surfaced a new operational gap: on 2026-09-11 an agent's
`docker compose down -v` destroyed every volume, key material included, and the
stack restarted healthy under a new issuer key with nothing to signal it
(`docs/INCIDENT_REPORT.md`) - key-material volumes are not yet protected against that.

**Productization pass, 2026-09-13 - the verdict stays `NO-GO — audit`.**
`docs/DESIGN_DELTA.md` #157-#159 record three things. Unauthenticated request
bodies and client registrations were unbounded, and are now limited, proved red
first. CI's main test job could never pass, because it had no database
(reproduced in a clean checkout); it is fixed. A release workflow now publishes
signed, attested images only for commits CI passed, and smoke-tests them with a
real login. And every long-running service restarts after a crash, measured at
1.5-1.6 s by killing each one. Neither workflow has run on GitHub yet, since
nothing was pushed, and none of this is a substitute for the external audit
that gates this verdict.

The full analysis, primary sources, and the decision not to build JWT mode are
in [docs/ACCESS_TOKEN_FORMAT.md](ACCESS_TOKEN_FORMAT.md).

---

## 8. What to do next

### If you are a developer evaluating adoption

1. Clone fresh and run `docker compose up --wait --build`, then
   `curl -sf http://localhost:8080/health`. The fresh clone matters — see §3.
2. Work through [QUICKSTART.md](../QUICKSTART.md). It is executed in CI-adjacent
   drills, not merely written.
3. Run `examples/rp-app/` against your own OIDC library before writing any
   integration code. If your library cannot complete that flow, §5 explains
   why, and you will know within an hour rather than a sprint.
4. Read §5 in full. Those four constraints account for essentially every
   first-day integration failure.
5. Decide against §6, specifically:
   - whether you will run the Postgres HA topology (`docker-compose.pg-ha.yml`,
     measured in `docs/DESIGN_DELTA.md` #156) or the single-node default
   - the unbounded RPO against whole-volume loss until you add a backup
     scheduler
   - the absence of an external audit

### If you are an auditor or funder scoping review

The highest-value targets, in order:

1. **The FROST signing path and quorum enforcement** — the property the whole
   design rests on. `crates/broauth-frost`, `crates/broauth-signer`, and the
   coordinator's ceremony code. Verified internally with a negative control;
   never reviewed externally.
2. **The OPAQUE integration** — parameter choices in particular. The Argon2
   parameters are `opaque-ke`'s untuned defaults, named as such in
   [AUDIT_SUMMARY.md](AUDIT_SUMMARY.md).
3. **Token issuance and verification** — the closed-type construction that
   fixes key and algorithm at registration time, which is what forecloses
   algorithm-confusion attacks.
4. **The admin credential path** — a real privilege-escalation defect was
   found and fixed here internally, which makes it a proven-fertile area
   rather than a speculative one.
5. **Encryption at rest** — `age` is pre-1.0 upstream software, used for the
   OPAQUE configuration and the FROST key shares.

Start from [AUDIT_SUMMARY.md](AUDIT_SUMMARY.md) for what internal review
covers, [THREAT_MODEL.md](THREAT_MODEL.md) for attack-by-attack coverage, and
[DESIGN_DELTA.md](DESIGN_DELTA.md) for every deviation from the original
design with its reasoning. `docs/AUDIT_COMMISSION.md` records the current
state of external review.

---

## 9. Final verification

All of the following were run against the image in §1 — built `--no-cache`
from a clean clone of the final commit, then deployed — with the checks
themselves executed **from that same fresh clone**, not from a working tree.

| Check | Result |
|---|---|
| `cargo fmt --all --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `cargo deny check` | advisories ok, bans ok, licenses ok, sources ok |
| `cargo test --workspace` | ~~**191 passed, 0 failed, 34 ignored**~~, exit 0 — **UNVERIFIED** (no run ID; contradicts §4's 194/0/34). Current, traced: **264/0/35** at `db4d342`, CI run `34915004022` |
| `./scripts/build-wasm.sh --check` | both committed copies match a fresh build, byte for byte |
| Live register → login → token → userinfo | see below |

The live flow was the repository's own end-to-end test
(`full_oidc_e2e_live_docker`) rather than a hand-written script, run against
the deployed image (**LIVE EVIDENCE**):

* dynamic client registration — **201 Created**
* `/v1/oidc/token` — `token_type: "DPoP"`, `expires_in: 3600`
* **id_token signature independently verified against the live JWKS**
* `/v1/oidc/userinfo` — returned `sub` matching the id_token's `sub`, plus
  the registered email

Two findings came out of this verification run itself and are recorded as
§3.9 rather than quietly fixed: CI had never executed the policy sandbox's
falsification tests, and one test resolved a binary in a way that broke under
a redirected `CARGO_TARGET_DIR`.

One environment note, for honesty about the run rather than the product: the
first attempt at this sweep died on a full 12 GB `/tmp` tmpfs, because the
clones and their build artifacts lived there. Reclaimed 91.7 GB of Docker
build cache and moved build output to the real disk. No image, volume or key
material was removed — the DKG ceremony state and all signer volumes were
verified present afterwards.
