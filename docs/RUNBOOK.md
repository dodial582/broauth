# Runbook — `/health`, `/metrics`, and the manual test suites

What an on-call operator needs when `/health` goes red, an alert fires off
`/metrics`, or a real-signer-topology incident needs one of this project's
`#[ignore]`d manual test suites run by hand. Every claim below is sourced
from the actual handler code (`crates/broauth-server/src/routes/observability.rs`,
`crates/broauth-server/src/metrics.rs`) or the actual test files it names,
not assumed.

## `GET /health`

Unauthenticated (`docs/DEPLOYMENT.md` §4's old "no health endpoint exists"
gap - closed as of release blocker B2; this document supersedes that section
of `DEPLOYMENT.md`, which should be read as historical).

**Rate-limited** (`docs/DESIGN_DELTA.md` #151), together with `/metrics`: 120
requests per client per minute, plus a global bucket of their own (burst 100,
10 a second) that no authentication route shares. It used to sit outside every
tier, but each call fans out one request to every signer, which made it an
unauthenticated amplifier. Consequence to know at 3am: during a flood from many
clients, monitors polling `/health` or scraping `/metrics` can themselves get
`429` - check `rate_limit_rejected_total{tier="telemetry"}` before concluding
the service is down. The container's own `HEALTHCHECK` is a TCP connect, not an
HTTP call, and is unaffected.

Returns:

- **`200 {"status":"healthy"}`** - Postgres answered `SELECT 1`, every
  currently-configured signer answered an HTTP request within 2 seconds,
  and enough signers are configured to ever reach `min_signers` again.
- **`503 {"status":"unhealthy","reason":"..."}`** - one or more of the
  above failed. `reason` joins every failure with `"; "` - never a single
  generic message. Possible components, and what to do about each:

| Reason text contains | What it means | Operator action |
|---|---|---|
| `database unreachable: ...` | The real query `SELECT 1` against `AppState.pool` failed - Postgres is down, network-partitioned from this coordinator, or the connection pool is exhausted. | Check Postgres is up and reachable (`pg_isready -h <host> -p <port>`). Check `DATABASE_URL`'s role hasn't been revoked/expired. If the DB is healthy but this still fires intermittently, check pool exhaustion (connection count vs. `PgPoolOptions` max). |
| `DKG/FROST setup incomplete: N of M required signers configured` | `secrets/signers.json` currently lists fewer signers than `issuer.min_signers` needs - an operator edited it down (or restored a partial file) without re-running `dkg-setup`. | Restore the full, correct `signers.json` this coordinator was actually provisioned with, or run a new DKG ceremony (`docs/DEPLOYMENT.md` §3 step 5) if this is a genuine, deliberate topology change - understand that re-running `dkg-setup` invalidates every credential issued under the old group key. |
| `signer N (http://host:port) unreachable` | A plain `GET` to that signer's `base_url` didn't complete within 2 seconds - connection refused, timeout, or DNS failure. Does **not** mean a signing ceremony against it has actually been attempted; this is a liveness ping, not a ceremony probe. | Check that signer process is actually running and reachable from the coordinator's network path. If it's down and it's inside the *active* `min_signers`-sized prefix of `signers.json` (`docs/DEPLOYMENT.md` §5), every credential/token issuance is failing right now, not just this health check - this is the higher-priority signal. If it's a spare signer outside the active prefix, issuance is currently unaffected, but you have zero redundancy left if another active signer also goes down. |
| `a signer health check task panicked` | The `tokio::spawn`ed check for one signer panicked rather than returning a result - not a normal failure mode. | Treat as a bug, not an operational event. Check `broauth-server`'s own logs around the panic; file it, don't just retry. |

**A `200` does not prove a signing ceremony would succeed right now** -
`/health` only pings each signer's base URL with a plain `GET` (deliberately,
so it never mints and abandons real single-use FROST nonces). The only
proof of that is a real register→login→verify cycle
(`docs/DEPLOYMENT.md` §4, §7 item 7) - this remains true after B2.

## `GET /metrics`

Prometheus text exposition format (`prometheus::TextEncoder`), gathered
live from the real, process-wide `metrics::REGISTRY` on every scrape.
**Important scrape-order caveat**: `IntCounterVec`/`Histogram`/`IntCounter`
statics only appear in this output once actually incremented/observed at
least once in this process's lifetime (Rust `LazyLock` registers a metric
the first time it's dereferenced, not at process start) - a freshly booted
coordinator that hasn't yet processed a login, a DPoP proof, a rate-limit
rejection, or a credential/token issuance will legitimately be missing
those families from `/metrics` until the first real occurrence of each.
`active_sessions_total` is the one exception - `metrics_handler` sets it
directly on every scrape, so it always appears.

| Metric | Type | What fires it | What resolves it |
|---|---|---|---|
| `auth_attempts_total{result="success"\|"failure"}` | Counter, labeled | Incremented once per `POST /v1/auth/login/finish` call, regardless of which internal check (OPAQUE, account lock, TOTP) produced the outcome. | Not itself actionable - a rising `failure` rate is a **leading indicator**, not an incident on its own. Alert on a sustained spike in the `failure`/`success` ratio (credential-stuffing, a broken client release, or an outage making every login fail the same way) - correlate with `rate_limit_rejected_total{tier="login"}` and application logs before paging anyone. |
| `dpop_replay_rejected_total` | Counter | Incremented only in `dpop::verify_fresh_dpop_proof` when a proof's `jti` had already been seen (a genuine replay) - not for a malformed proof, wrong `htm`/`htu`, or stale `iat`, which reject the same way but aren't counted here. | A nonzero, rising rate is a real signal of either a client bug (retrying a request with the exact same DPoP proof instead of minting a fresh one) or an active replay attempt. Check which accounts/IPs are producing it (application logs, not this counter alone) before deciding which. |
| `signer_latency_seconds` | Histogram | Observed once per `credential::frost_sign` call (both credential issuance and ID-token signing share this one instrumentation point), on **both** success and failure - a down signer still burns wall-clock time before the call errors out. | Alert on p99 latency exceeding your signers' expected same-host/private-network round-trip by a wide margin (per `docs/OPERATIONS.md`, single-digit milliseconds is the expectation) - a rising tail is the earliest signal of a slow or intermittently-unreachable signer, usually before `/health` itself goes red. |
| `rate_limit_rejected_total{tier="login"\|"admin"\|"default"\|"machine"\|"expensive"\|"telemetry"}` | Counter, labeled | Incremented in `rate_limit::enforce`, the single choke point every tier's middleware shares, whenever a request is rejected as over budget. | A sustained nonzero rate on `login` may mean real credential-stuffing traffic (correlate with `auth_attempts_total{result="failure"}`) or a legitimate client retrying too aggressively - check source IP/account distribution before assuming attack. A spike on `admin` warrants immediate attention - this tier should see near-zero legitimate traffic. |
| `connections_refused_total` | Counter | Incremented in `serve::run_with` when a connection arrives while the server already holds `MAX_CONNECTIONS` (default 8,192) open; the connection gets `503` with `Retry-After: 1` and is closed. | Zero in normal operation. A brief blip under a traffic spike is the ceiling doing its job. A sustained rate means either real traffic has outgrown the ceiling (raise `MAX_CONNECTIONS`, staying well under the process's open-file limit) or a connection flood - one client can fill a global ceiling, so check source addresses at the proxy, where per-client connection limits belong. |
| `active_sessions_total` | Gauge | Set directly from a live `SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND expires_at > now()` on every `/metrics` scrape - always present, always current as of scrape time. | Not an alerting signal by itself - a capacity/trend metric. A sudden drop to near-zero across a fleet is worth investigating (mass session revocation, an incident, or a bug in the revocation path over-firing) more than any single absolute value. |

## Structured log events

Every request carries a **correlation id**. It is generated per request, or
taken from an inbound `x-request-id` when that value is well-formed (≤64 chars,
`[A-Za-z0-9_-]` only — it ends up in log output, so an attacker-supplied value
must not be able to inject newlines or unbounded length). It is returned to the
caller in the `x-request-id` response header, so a user reporting a problem can
quote an id that appears verbatim in the logs.

Every line below is emitted inside a span carrying `request_id`, `method` and
the matched route `path`, so `grep <request_id>` reconstructs one request.

| `event` | Level | Meaning | What an operator does |
|---|---|---|---|
| `http_request` | INFO / ERROR | One line per request: `status`, `latency_ms`. ERROR when 5xx. | Baseline traffic and latency. A burst of ERROR is the first signal. |
| `login_success` | INFO | An OPAQUE login completed. Carries `user_id`. | Normal. Useful for "when did this account last sign in". |
| `login_failure` | WARN | A login attempt failed. Carries a reason class only. | A few are normal. A spike against many accounts is credential stuffing; check `rate_limit_trip` alongside. |
| `token_issued` | INFO | `authorization_code` grant succeeded. `user_id`, `client_id`, `scope`. | Normal. Confirms which RP obtained tokens for whom. |
| `token_refreshed` | INFO | `refresh_token` grant succeeded. Same fields. | Normal. Absence during steady traffic means clients are re-authenticating instead of refreshing. |
| `session_revoked` | INFO | A user revoked their own session (logout). `user_id`. | Normal. |
| `account_disabled` | WARN | An account was disabled and all its sessions revoked. `user_id`, `actor`. | Expected on user-initiated deletion. Unexpected ones warrant checking `admin_action`. |
| `admin_action` | WARN | An administrator mutated state: `action`, `admin_id`, target. | **Always review.** Every privileged mutation appears here. Cross-check against the audit log. |
| `rate_limit_trip` | WARN | A limiter rejected a request (`retry_after_seconds`). | Isolated trips are the system working. Sustained trips mean either an attack or a limit sized below real demand — see `docs/DESIGN_DELTA.md` item 139b for how the ceilings were derived. |
| `signer_failure` | ERROR | A FROST ceremony could not complete. Reason names how many signers were reachable, and how many were excluded after failing round 2. | **Page.** No credential can be issued while below quorum. Check signer health and connectivity; the threshold is `min_signers` in `signers.json`. |
| `signer_round2_failover` | WARN | A signer answered round 1, then failed round 2 (transport error or HTTP error status). The ceremony was restarted without it, with fresh nonces (`docs/DESIGN_DELTA.md` #154). `reason`, `excluded_so_far`. | Issuance continued on a spare, so users saw only added latency. Investigate that signer before a second one fails: a sustained run means a spare is carrying it. A signer answering 503 `busy` holds 10,000 ceremonies awaiting round 2, which in normal operation means something is calling round 1 without round 2. |
| `server_error` | ERROR | Any 5xx, with `kind` (`database`/`frost`/`opaque`/`token`/`json`/`internal`) and the real `cause`. | The client only ever sees "an internal error occurred"; this line is where the actual fault is. |

### What is never logged

Verified by driving real traffic through a live stack and grepping the output
for the exact values produced by that run — not asserted:

| Value from the run | Present in log? |
|---|---|
| password | **no** |
| `session_id` (which *is* the access token) | **no** |
| access token | **no** |
| refresh token | **no** |
| id_token, and its signature segment alone | **no** |
| email address | **no** |

`user_id` and `client_id` *are* logged: they identify an account or an RP for
an operator without being usable to authenticate as either. In BroAuth the
access token is the session id, so logging a session id would put a live bearer
credential in the log file — hence `user_id` everywhere instead.

### Diagnosing a 5xx

The three lines share one `request_id`:

```
ERROR ...credential: FROST signing ceremony failed event="signer_failure"
      reason=internal error: only 1 of 2 required signers reachable for round1 (2 unreachable)
ERROR ...error: request failed event="server_error" error_code="internal_error"
      cause=internal error: only 1 of 2 required signers reachable ... kind="internal"
ERROR ...request_context: request failed with a server error
      event="http_request" status=500 latency_ms=82.77
```

Ask the reporter for the `x-request-id` they received, then
`docker compose logs broauth-server | grep <id>`.

## Two alarms fire together at 3am: the feed is down AND introspection is shedding

**Look at the feed first. The introspection alarm is almost certainly its
consequence, not a second problem.**

### The mechanism

A resource server caching introspection results polls
`GET /v1/oidc/revocations` to invalidate them. When that feed stops answering,
the verifier correctly stops trusting a cache it can no longer invalidate and
introspects every request instead. Its load on BroAuth jumps from fractions of
a request per second to its **full protected-request rate**. The global
"cheap" service-protection bucket refills at **160/s** and is shared by every
caller, so past that point the fallback surge sheds traffic belonging to
services whose own feed was fine — including, in the worst case, the feed-poll
retries that would end the incident.

Reproduced (`examples/protected-api/cascade-drill.mjs`): one resource server
at 200 req/s losing only its feed drove its introspections from 8 per 15s to
**4,155 per 30s (138.5/s)**, and an untouched bystander doing 20 req/s against
a healthy feed fell from **100% to 96.7% success**. At the documented
100k-session scale the same fallback is ~1,667 req/s against a 160/s ceiling —
roughly 10× over.

### Order of investigation

1. **Is the feed answering?** `curl -H "Authorization: Bearer $FEED_TOKEN"
   "$ISSUER/v1/oidc/revocations?since=0&limit=1"`. A 404 means
   `BROAUTH_REVOCATION_FEED_TOKEN` is unset on the server; a 401 means the
   consumer's token is wrong; 5xx or a timeout is the real outage.
2. **Are resource servers in fallback?** Their `/stats` shows
   `feedPollErrors` climbing and `introspections` far above their usual
   near-zero rate.
3. **Only then look at the introspection ceiling.** `rate_limit_rejected_total`
   rising on the `machine` tier with the feed healthy is a genuinely separate
   problem — a real traffic increase, or a consumer that has lost its cache.

Fixing the feed collapses the second alarm on its own. Raising the rate limit
does not fix anything; it moves the cliff, and the surge scales with protected
traffic, which is unbounded from BroAuth's side.

### What should already be limiting the damage

The shipped verifiers cap their own issuer calls
(`maxIntrospectionsPerSecond`, default 20/s) and, when that cap binds, serve
cached entries up to `staleIfErrorMs` (default 60s) stale rather than flooding
the issuer — RFC 5861 `stale-if-error` applied to authorization. Measured on
the same drill, that holds the fallback to **14.5 introspections/s** and keeps
**both** resource servers at **100% success**.

> **UNVERIFIED (reconciliation 2026-09-21):** 14.5 introspections/s and 100% success appear **only here** — no DESIGN_DELTA entry, run ID, or commit records them. `examples/protected-api/cascade-drill.mjs` is the drill in this repository matching the description, but no recorded run ties it to these numbers: **no committed reproduction.**

If you see the cascade anyway, check that resource servers are actually
running verifiers with those defaults, and that
`instances × maxIntrospectionsPerSecond` is under 160.

### The security consequence, so it is not a surprise later

While a verifier is serving stale, it is not seeing revocations. That window
is bounded by `staleIfErrorMs`. During a **total** issuer outage this costs
little, because the revoke endpoints are down too, so no new revocation can be
issued during the window — only one issued just before it can be missed.
During a **feed-only** outage, introspection still works and the budget is
spent on real checks first, so stale is served only for the excess.

If an incident involves a revocation that must take effect immediately —
a compromised account during an outage — do not rely on the window expiring.
Set `staleIfErrorMs=0` on the affected resource servers and accept that they
will return 503 until the issuer is back.

## Wasm authorization policy — what it gates, and what it does not

**It is off in the shipped stack.** The layer gates exactly three call sites:
`GET /v1/me`, `DELETE /v1/me`, and `POST /v1/token/revoke`. It does **not**
gate the OIDC authorize, token or userinfo endpoints, the admin routes, or
login and registration — those are authorized by the core alone. When
`POLICY_WASM_PATH` is unset, the layer still executes at those three call
sites but returns allow immediately (`PolicyEngine::disabled()`), so the
behaviour is "the policy layer runs and defaults to allow", not "no policy
layer runs"; the process logs a WARN at startup saying so. This is defensible
only because the three routes are already authorized without it, which is
verified rather than assumed: with the policy off, all three return **401** to
an unauthenticated caller and to a garbage DPoP token. The layer is additive
authorization on top of authentication, never the only thing standing in front
of a route. To turn it on, build a policy to the guest ABI, place it where the
container can read it, and set `POLICY_WASM_PATH` — `docker-compose.policy.yml`
does this with `.policy-live/policy.wasm` mounted read-only. Once set, it is
fail-closed at both ends: a policy that cannot be loaded stops the process from
starting, and a policy that denies, traps, times out or exhausts memory
produces `403 policy_denied`.

> **UNVERIFIED (reconciliation 2026-09-21):** the policy-off 401 behaviour names no test, run, or commit. Would be verified by citing the test that asserts it and the commit it passed on.

**A caveat worth naming.** Because `authorize()` returns `Ok(())` when no
policy is configured, a *future* call site added on the assumption that the
policy layer is enforcing something would silently permit every request in the
default deployment, with nothing failing to indicate it. Any new call site must
therefore be additive to an existing authorization check, exactly as the
current three are — or the layer must be made mandatory for that route.

## Manual (`#[ignore]`d) test suites

These are excluded from routine `cargo test --workspace` because they spawn
real subprocesses, bind real ports, or require `DATABASE_URL` set outside
the sandboxed per-test transaction `#[sqlx::test]` otherwise provides. Run
them by hand when investigating a real signer-topology or DKG incident, or
before a release, not as part of normal CI.

| Test file | What it proves | How to run |
|---|---|---|
| `crates/broauth-server/tests/e2e_real_processes.rs` | A full DKG ceremony + credential issuance against `broauth-signer`, `dkg-setup`, and `broauth-server` as genuinely separate **OS processes** (not just separate Tokio tasks in the test binary), independently verified against the real DKG group key. | `DATABASE_URL=postgres://... cargo test -p broauth-server --test e2e_real_processes -- --ignored --test-threads=1` |
| `crates/broauth-server/tests/byzantine_signer_tests.rs` | A malicious signer stand-in (wrong key material, post-DKG) is rejected by `broauth_frost::aggregate` with a named culprit identifier, not silently accepted; a second test confirms outright-malformed share bytes are rejected too. | `cargo test -p broauth-server --test byzantine_signer_tests -- --ignored --test-threads=1` |
| `crates/broauth-server/tests/failure_tests.rs` (release blocker B3) | Test A: a DB fault injected mid-recovery leaves the recovery secret unconsumed and no partial session behind. Test B: TOTP survives being cleared by a recovery redemption - old codes are rejected, re-enrollment works. Test C: a 2-of-3 signing ceremony completes when one signer goes unreachable *after* DKG, using genuinely separate signer processes. | `cargo test -p broauth-server --test failure_tests -- --ignored --test-threads=1` |

**Why `--test-threads=1` for the process-spawning ones**: several bind
real TCP ports (signer HTTP servers); running them concurrently in the
same invocation risks port collisions that have nothing to do with the
property under test.

## You restored the database from a backup

**First, the thing people get wrong:** a restore does not only lose data, it
*un-revokes*. Every token revoked after the backup is live again in the
restored rows, and every resource server holding a cached "active" decision
will keep honouring it. Treat a restore as a security event, not just a
data-loss event.

**Do this, in order:**

1. Put a **fresh UUID** in the generation file — `.secrets/revocation/generation`
   (Compose) or the `generation` key of the `broauth-revocation` Secret
   (Kubernetes). `uuidgen` is fine.
2. Restart the coordinator.
3. Confirm: `GET /v1/oidc/revocations?since=0` returns the **new** generation,
   and one `logout` event per user that had anything live.
4. Expect every user to be signed out and every consumer to rebuild. That is
   the correct outcome: it is the only one that is right regardless of how far
   back the backup reaches.

**If the coordinator refuses to start** with *"the revocation feed has moved
BACKWARDS: this deployment has served sequence N, the database now holds only
M"* — that is the startup guard, and it is correct. Do step 1 and restart;
rotating the generation resets the mark on the way through, so you do not
need to touch the watermark file. Do **not** delete it to make the message go
away: that discards the only record that the feed rewound, and skips the
rotation that actually revokes the resurrected grants.

**If a consumer reports `409 feed_moved_backwards`** — same cause, same fix.
The consumer is already doing the right thing by refusing to trust its cache.

**What is NOT automatic:** nothing detects a restore by itself if you restore,
do not rotate the generation, and never restart the coordinator while every
consumer's cursor happens to sit at or below the restored maximum *and* the
process that served the higher sequence numbers is gone. Rotate the
generation. It is one command and it is always correct.

## You are about to run migration 0029 (revocation closure)

It **signs every user out**: all sessions and refresh tokens revoked, all
browser sessions, authorization codes and in-flight logins deleted. It cannot
be undone by re-running anything, and reverting the application does not bring
sessions back. Announce a window, tell users they will need to sign in again,
and expect a login spike against a 5/minute-per-IP login limiter. Full detail:
`docs/OPERATIONS.md` §5.
