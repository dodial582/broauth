# Protecting your own API with BroAuth

`examples/rp-app` proves the **login** half works with a standard OIDC library.
This is the other half: **your** service, holding **your** data, deciding
whether to trust a token someone just presented to it.

This half has no standard library support in any language, which is the single
biggest cost of adopting BroAuth. So it is written out here, twice, in ~150
lines each, for you to copy.

| File | What it is |
|---|---|
| `dpop-verifier.mjs` | Node verifier. Stdlib only (`node:crypto` webcrypto). |
| `verify_dpop.py` | Python verifier. Stdlib plus `cryptography`. |
| `server.mjs` | A tiny resource server using the Node verifier. |
| `revocation-lag-drill.mjs` | Measures the real revocation lag, both modes. |
| `refresh-supersession-drill.mjs` | Proves a refresh-superseded token is refused via the feed alone. |
| `load-drill.mjs` | The load harness behind every number in the sizing section. |
| `outage-drill.mjs` | Measures what happens when the issuer is unavailable. |
| `cascade-drill.mjs` | Proves a feed outage at one resource server no longer takes down others. |
| `test/` | Regression suites, Node and Python, against a stub issuer. No Docker. |

## Run it

```bash
node examples/protected-api/server.mjs          # listens on :4000
cd examples/rp-app && RP_CALLBACK_PATH=/cb-api node server.mjs
# sign in at http://localhost:3000, then click "Call the protected API"
```

## Why a resource server needs the issuer at all

BroAuth's access token is **opaque** — a reference to a session row, not a JWT.
That is deliberate: revocation is immediate and real rather than "immediate
once the JWT expires". The consequence is that you cannot validate one offline.

RFC 9449 §7.1 requires you to confirm the DPoP proof was signed by the key the
**token** is bound to. With a JWT you read `cnf.jkt` out of the token. With an
opaque token you ask the issuer, which is what
`POST /v1/oidc/introspect` (RFC 7662) is for:

```
POST /v1/oidc/introspect
Authorization: Basic base64(urlencode(<your API identifier>) ":" urlencode(<your secret>))
token=<the access token>

{"active":true,"sub":"...","exp":1788...,"token_type":"DPoP","aud":"<your API identifier>",
 "cnf":{"jkt":"wuduTsuA3QpUXIu1Iwk9v6MUWn_2KxQVmueYh6kwGrI"}}
```

**Your API must be registered with the issuer, and authenticate.** RFC 7662 §4
requires it; BroAuth answers 401 `invalid_client` to anyone else, and tells an
authenticated API only about tokens issued *for it* (`aud` = its identifier;
any other token, including a first-party one, is `{"active":false}`). The
operator lists each API's identifier and the SHA-256 of its secret in the
issuer's resource-server registry (`crates/broauth-server/src/resource_servers.rs`);
you give both verifiers the secret: `introspectionSecret` (Node) /
`introspection_secret=` (Python), or `BROAUTH_INTROSPECTION_SECRET` for
`server.mjs`. A 401 from the issuer means *your* credentials are wrong, and the
verifiers report it as a 500 (your misconfiguration), not a 503. *(Added
2026-09-22, DESIGN_DELTA #175; before that the endpoint accepted any caller.)*

Skipping that call leaves you checking only that the caller holds *a* key, not
*the* key — which a stolen token plus any freshly generated key would satisfy.

## What the verifiers check

In order: `Authorization: DPoP <token>` present · proof is a compact JWS with
`typ=dpop+jwt`, `alg` of `EdDSA` **or** `Ed25519`, an embedded public OKP `jwk`,
and none of `jku`/`x5u`/`x5c`/`crit` · signature verifies · `htm` matches ·
`htu` matches your URL with query and fragment stripped · `iat` is fresh ·
`jti` unseen · `ath` equals `base64url(sha256(token))` · introspection says
`active` and `cnf.jkt` equals the RFC 7638 thumbprint of the proof key.

Both accept `EdDSA` and `Ed25519` as the algorithm name because both are in
real use for the same thing — `openid-client` emits the latter. A verifier that
takes only one of them rejects real clients, which is how this was found.

## Optional: cache introspection, poll the revocation feed

Off by default, and **the immediate-revocation guarantee belongs to the
default**. Turn it on and the resource server caches introspection results and
polls `GET /v1/oidc/revocations?since=` to invalidate them:

```bash
# on BroAuth
BROAUTH_REVOCATION_FEED_TOKEN=<a long random string>
# on your resource server
BROAUTH_REVOCATION_FEED_TOKEN=<the same string> BROAUTH_FEED_POLL_MS=5000 \
  node examples/protected-api/server.mjs
```

```js
createVerifier({ issuer, audience, cache: { feedToken, pollIntervalMs: 5000 } });
```
```python
verify_dpop.enable_cache(issuer=..., feed_token=..., poll_interval=5.0)
```

**Revocation lag is a function of the poll interval**, and here is what that
actually costs, measured with `revocation-lag-drill.mjs` against a live stack
rather than asserted:

| Mode | Observed lag until the API rejected | Requests accepted after revocation |
|---|---|---|
| **Uncached (default)** | **11.8 ms** — one revoke call plus one request | **0** |
| Cached, 1000 ms poll | 892 ms / 402 ms / 901 ms over three runs | 2 / 1 / 2 |
| Cached, 5000 ms poll | 2,896 ms | 6 |

The cached numbers land wherever in the poll interval the revocation happened,
and never exceed it. Pick the interval deliberately: there is no setting at
which caching gives you what the uncached path gives you.

Two failure modes the cache handles, because getting them wrong fails in the
unsafe direction:

* **The feed is unreachable.** Cached entries stop being served once the last
  *successful* poll is older than `maxFeedStalenessMs` (two poll intervals by
  default). A cache you cannot invalidate is worse than no cache, so it
  degrades to introspecting rather than to trusting stale state. Measured
  end to end in "The availability envelope" below — including the defect where
  this check keyed on the last *failure* and therefore never fired.
* **The feed moved backwards** (`409 cursor_ahead_of_feed`, or
  `oldest_available` past your cursor). The whole cache is dropped and the
  cursor restarts at 0.
* **The feed's generation changed** (`409 feed_generation_mismatch`). Every
  poll with `since > 0` carries the `generation` the issuer returned with the
  cursor. After a database restore the operator rotates it, and the 409 is the
  rebuild signal, handled like the case above. The issuer refuses a positive
  cursor sent *without* a generation. Before 2026-10-09 both verifiers omitted
  it and were refused on every poll after their first: each cycle dropped the
  whole cache and re-read page one, and the verifier never got further. That
  is fixed here, and pinned by `crates/broauth-server/tests/feed_consumer_contract_tests.rs`,
  which runs both verifiers, unmodified, against the real feed. The
  `test/stub-issuer.mjs` suites could not see it: the stub has no generation.

## Sizing the cached mode: the formula, and where it breaks

Everything below is measured against a live stack, not modelled. Reproduce
with `load-drill.mjs` (`mint` a session pool once, then `load` it).

### The formula

A caching resource server's load on BroAuth **does not depend on how much
traffic your API serves.** It depends on how many tokens you hold and how
often you re-check them:

```
X  ≈   T / A        +        R / P
       ^^^^^                 ^^^^^
       revalidation          feed polling
```

| | |
|---|---|
| `X` | requests per second against BroAuth |
| `T` | live tokens in the cache (≈ your concurrent sessions) |
| `A` | `maxAgeMs` — the hard cap on cache entry age, in seconds |
| `R` | number of resource-server instances (each polls independently) |
| `P` | `pollIntervalMs` — the feed poll interval, in seconds |

**Measured at the shipped defaults** (`A` = 3,600 s, `P` = 5 s), one resource
server, 1,658.6 protected req/s sustained for 60 s, 100,030 requests, all
`200`, 10 live tokens:

| Term | Measured |
|---|---|
| `T / A` — revalidation | **0.166 /s** (the 10 cold-start misses; at A=3,600 s revalidation is ~0 over a minute) |
| `R / P` — feed polling | **0.216 /s** |
| **Total against BroAuth** | **0.381 /s** — against a 160 /s ceiling |

Cache hit ratio **0.9991**; protected-request latency **p50 5.9 ms, p95
6.6 ms, p99 7.1 ms**.

The formula was also checked where the revalidation term is large enough to
see: forcing `A` down to 6 s with 19 tokens predicts 19/6 = 3.17 /s and
measured **3.46 /s**, with feed polling at **0.199 /s** against a predicted
0.20.

Note what is absent from the formula: the request rate. Serving 1,655 req/s
and serving 16 req/s put the same load on BroAuth.

### The formula is only true with request coalescing

Both shipped verifiers coalesce concurrent misses for the same token
(single-flight). Without it, every in-flight request holding a token whose
entry has just expired introspects independently. Measured, same run, with
coalescing removed: **100.3 introspections/s where the arithmetic says 3.3, a
30× amplification**, and the resulting bursts exceeded the service-protection
bucket and returned **5,000 user-visible failures** — even though the average
was comfortably under the ceiling. If you port this to another language, port
the coalescing.

### Where it breaks

The ceiling is BroAuth's global "cheap" service-protection bucket: **160
req/s**, refilling continuously, shared across every caller. Measured
uncached: clean at 100, 140 and 160 req/s with zero failures; at 200 req/s
the bucket drains and failures begin.

Rearranged, `T/A + R/P < 160` bounds how many resource servers you can run.
At the shipped `A` = 3,600 s, revalidation costs `T/3600` and the rest is
yours:

| Live tokens `T` | `T/A` at A=3,600 s | Resource servers affordable at P=5 s |
|---|---|---|
| 1,000 | 0.28 /s | ~798 |
| 10,000 | 2.8 /s | ~786 |
| 100,000 | **27.8 /s** | **~661** |

**This is what closing the supersession gap bought.** `A` used to be the only
thing bounding staleness for a refresh, so it had to be small — and at 100,000
live tokens a 60-second `A` costs 1,667 introspections/s, which is *exactly*
what not caching costs at that scale (100,000/60 = 1,667). Now that the feed
carries supersession, `A` is a backstop and can sit at the token lifetime, so
the same deployment pays **27.8 /s** instead. That is the whole difference.

Lowering `A` still costs `T/A`, so if you want a tighter backstop, size it:
`A ≥ T / (160 − R/P)`. At 100,000 tokens and P=5 s with one resource server
that is `A ≥ 626 s`. Shard users across resource servers to reduce `T` per
instance if you need `A` smaller than that.

### The two revocation lags, and what is left in the second one

Before BroAuth's migration 0023 the refresh grant revoked the old session and
wrote **no** `revocation_events` row, so the most frequent way a session stops
being valid was invisible to the feed. Measured then, with the age cap
disabled: a caching resource server returned **`200` indefinitely** for a token
the issuer reported `active: false`.

That is fixed at the root. `SessionRepository::revoke_and_create` now writes a
`session_superseded` event **in the same transaction as the revocation** —
outside it, the event could be lost after the revoke committed, or land before
it and let a consumer re-cache a dead token. Measured after the fix, with the
age cap **disabled** so only the feed could act, driving a real
`refresh_token` grant:

| | Observed lag | Requests accepted after supersession |
|---|---|---|
| **Cached, feed only, no age cap** | **3,876 ms** (P = 5,000 ms) | 9 |
| **Uncached (control)** | **14.1 ms** | **0** |

Reproduce with `refresh-supersession-drill.mjs`.

The historical drill above covered an ordinary same-user refresh. It did
not establish feed completeness, concurrent publication safety, or an SLA.
The current audit and invalidation matrix are in
[REVOCATION_COMPLETENESS.md](../../docs/REVOCATION_COMPLETENESS.md).
The current lag model is:

| Revocation kind | Lag |
|---|---|
| Committed session invalidation with a published event, healthy feed | Poll wait plus scheduling, transport and page-drain time; bounded by cache age/expiry for existing entries |
| Expiry | Checked locally against `exp`; requires adequate clock synchronization |
| Feed/introspection outage | Configured feed staleness and stale-if-error windows, cache age and expiry; not a `P` guarantee |
| Logout and admin-credential revoke | Only their documented session/credential is revoked; they do not revoke every external API grant |

The audit found a missing admin-disable event, non-atomic publishers, cursor
commit-order loss and consumer races. The local repair addresses these;
full lifecycle and disaster-recovery guarantees still have explicit limits
in the audit. Natural expiry needs no event because the verifier checks
`exp`, including delayed introspection responses. `A` remains a backstop for:

* a future code path that revokes a session and forgets to emit — precisely
  the bug that was just fixed, which is reason enough to keep a backstop;
* an operator changing `sessions` directly in the database;
* clock skew making a cached `exp` look further away than it is.

`session_superseded` is deliberately its own event type rather than reusing
`logout`, so a consumer can tell a routine rotation from a security
revocation. If you alert on the feed, alert on the others and not this one:
at 100,000 sessions on 3,600 s tokens it fires ~27.8 times a second all day.

### The feed itself, under the load the envelope assumes

At the documented target the feed is not idle: refresh alone writes ~27.8
`session_superseded` rows/s, ~2.4M a day. Measured against a feed holding
**2,400,024 retained events**:

| | Measured |
|---|---|
| `?since=` page latency at 27 / 100k / 1M / 2.4M rows | **1.5 / 2.1 / 2.2 / 2.2 ms p50** — flat |
| Plan for the page query | `Index Scan using revocation_events_pkey`, 12 buffers |
| Plan for `MIN`/`MAX` (runs on every request) | two `Index Only Scan` InitPlans, 9 buffers, 0.069 ms |
| Response size | 169 bytes/event; a caught-up 5 s poll ≈ 22 KiB, a full 1000-event page 159 KiB |

**Catch-up is where the default was wrong.** At 27.8 events/s a consumer
polling every 5 s must absorb ~139 events per poll to hold station. The old
default page size was 100. Measured, same live write stream:

| Consumer | Absorbed/poll | Lag over 45 s |
|---|---|---|
| Old default (100/page, one page per poll) | 100 | **8 → 59 → 137 → 153, never recovers** |
| Shipped (`limit=1000`, drains `has_more`) | 117 | **0 → 0 → 0** |

The default is now 1000. Draining `has_more` remains **required** — no fixed
page size covers an arbitrary backlog.

**Cold start must seek to the head, not drain history.** A consumer with an
empty cache has nothing for history to invalidate. Draining it anyway, against
a 24 h feed:

| Cold start | Requests | Outcome |
|---|---|---|
| Draining from `since=0` | **1,778 in 6.2 s** | shed with `429` — it exhausted the *global* service-protection bucket, degrading every other caller, after absorbing 1.78M events it had no use for |
| Seeking to `newest_available` | **5** | cursor at head, 0 events drained, 0 errors |

Both shipped verifiers now seek to head on startup. `since=0` remains correct
for a *rebuild*, where the cache was dropped and nothing after that point may
be missed.

**Retention, and why it is selective.** `revocation_events` is an append-only
SSF/audit trail, and what "delete" means against it is an open question with
possible retention obligations. So only `session_superseded` is pruned — it
records a token rotation, not a security event, and it is the only type that
grows without bound. Every security revocation type is retained forever.
`REVOCATION_EVENT_RETENTION_SECONDS` defaults to 24 h. Measured: one sweep
deleted **2,405,619** supersessions and left all 24 security events
(`logout` 14, `account_disabled` 5, `credential_revoked` 4,
`account_recovered` 1) untouched; the prune uses a partial index
(`Bitmap Heap Scan`, 12.3 ms to delete 5,000 of 2.4M rows, 73 heap blocks).

**Falling off the window fails closed.** A cursor below the retained range now
gets `409 cursor_behind_retention` rather than a `200` page that silently
starts after the events it missed — that would leave a consumer serving a
cache which revocations it never saw had already invalidated. A revocation
feed that drops events quietly fails open, which is worse than no feed.

**And the envelope holds with the feed actually working.** Every earlier
cached-path number was measured against a feed carrying 24 total events. Re-run
with 2.4M retained and 27.8 events/s being written throughout:

| | Idle feed | Feed under load |
|---|---|---|
| Protected traffic served | 1,658.6 req/s | **1,666.9 req/s** |
| Total load on BroAuth | 0.381 /s | **0.383 /s** |
| Cache hit ratio | 0.9991 | **0.9992** |
| p99 | 7.1 ms | **7.5 ms** |

with 1,458 real feed events absorbed across 13 polls and zero poll errors.

### The availability envelope: how long can BroAuth be down?

`docs/PRODUCT_READINESS.md` §7 says the availability coupling is structural.
This is the number that makes that concrete. Measured with
`outage-drill.mjs`, 20 req/s of steady protected traffic, a 30 s outage
induced at T+15 s:

| Resource server | Serves for | Then returns | Recovery after restore |
|---|---|---|---|
| **Uncached (default)** | **0.4 s** — effectively nothing | `503` | 1.5 s |
| **Cached, shipped defaults** | **59.7 s** (82 requests) | `503` | 1.4 s |
| Cached, `staleIfErrorMs` disabled | 8.6 s (~2 poll intervals) | `503` | 1.4 s |

So: **with caching on, a resource server keeps serving authenticated traffic
for just under a minute after BroAuth becomes unreachable, and then stops.**

Which knob governs that changed, and the earlier figure in this file was
superseded rather than merely refined. Before the cascade brake existed, the
bound was `maxFeedStalenessMs` — two poll intervals, 8.6 s measured — because
past it the verifier fell back to introspecting, which an unreachable issuer
cannot answer. Now `stale-if-error` catches that fallback, so the bound is
`staleIfErrorMs` (60 s default), measured at **59.7 s**. Roughly seven times
longer, as a side effect of stopping the cascade rather than as a goal.

The trade is explicit and unchanged in kind: a longer window survives a longer
outage and lengthens by exactly as much how long a revocation can go unseen.
Set `staleIfErrorMs: 0` to get the old behaviour back.

That is the honest ceiling. Caching converts a total outage from *instant*
failure into *seconds* of grace; it does not make a resource server survive
an issuer outage. Nothing short of offline-validatable tokens does
(docs/ACCESS_TOKEN_FORMAT.md).

**A feed outage alone is survivable indefinitely.** The two failures are not
the same, and the drill runs both:

| Failure | What happens |
|---|---|
| Feed route 5xx, introspection healthy | **No user-visible impact** — 598/598 requests still `200`. The resource server stops trusting the cache and introspects every request instead: measured, introspections rose from 7 to 502 over the same window. |
| BroAuth entirely unreachable | Cache covers ~2 poll intervals, then `503`. |

Note what is hidden in the first row: during a feed outage a cached deployment
silently becomes an uncached one, so its load on BroAuth jumps from
`T/A + R/P` to its **full protected-request rate**. At the 100k figures that is
1,667 req/s against a 160 req/s ceiling. That is not a cost to size for, it is
a cascade — see "The fallback cascade, and the brake on it" below, which
reproduces it and shows what stops it.

**Errors during an outage must not look like authentication failures**, and
two defects here were found by running this drill rather than by reading the
code:

* A refused connection escaped the verifier as a plain `TypeError` and the
  resource server answered **`500`**. Now `503`.
* Every `DpopError` carried `WWW-Authenticate: ... invalid_token`, including
  the 503s. That tells a client its token is bad when it is fine; a
  well-behaved client discards it and re-authenticates — against the issuer
  that is down, turning one outage into a login stampede on recovery. A 503
  now carries `Retry-After` and no challenge:

```
HTTP/1.1 503
Retry-After: 5
{"error":"temporarily_unavailable","error_description":"introspection unreachable: fetch failed"}
```

A third defect was the reason this section has real numbers at all: the
staleness check keyed on the time of the **last failure**, which every failing
poll refreshes, so "time since last error" never grew and the cache was served
for the entire outage — the opposite of the documented design. Measured before
the fix: 1,488 cache hits and 7 introspections through a 30 s feed outage. It
now keys on the last **successful** poll.

### The fallback cascade, and the brake on it

The paragraph above says a feed outage turns a cached deployment into an
uncached one. That is not merely a cost to size for — it is a **positive
feedback loop**, and it was reproduced before it was fixed:

> feed degrades → verifier stops trusting its cache → introspects every
> request → global 160/s bucket sheds → *everyone* fails, including the
> feed-poll retries that would end the incident.

Measured with `cascade-drill.mjs`. RS-A caches and its feed is killed; RS-B is
a bystander whose feed is healthy, whose traffic never changes, and which
talks to BroAuth directly:

| | Before the brake | After |
|---|---|---|
| RS-A introspections, 30 s outage | **4,155 (138.5 /s)** | **434 (14.5 /s)** |
| RS-A success during outage | 93.0 % | **100 %** |
| **RS-B success during outage** | **96.7 %** | **100 %** |
| RS-A success during recovery | 86.8 % | **100 %** |
| RS-B success during recovery | 95.0 % | **100 %** |

RS-B never lost its feed and never changed its traffic. It failed because
RS-A's fallback consumed a bucket they share. That is the cascade, and 96.7 %
understates it: at the documented 100k scale the same fallback is ~1,667 req/s
against a 160 req/s ceiling.

**The fix is in the verifier, not the server.** BroAuth cannot tell a
legitimate introspection surge from a fallback stampede — they are the same
requests — and raising the ceiling only moves the cliff, because the surge
scales with protected traffic, which BroAuth does not control. Three
mechanisms, all shipped, in the order they engage:

1. **A token bucket on the verifier's own issuer calls**
   (`maxIntrospectionsPerSecond`, default 20/s). This is the actual brake. Size
   it so `instances × the cap` stays under 160/s; the default fits eight
   resource servers in simultaneous fallback.
2. **Bounded serve-stale when that cap binds** (`staleIfErrorMs`, default 60 s)
   — RFC 5861's `stale-if-error` applied to authorization: *"when an error is
   encountered, a cached stale response MAY be used to satisfy the request …
   its value indicates the upper limit to staleness"*. Used only when the
   budget is gone or introspection actually failed, never in preference to a
   real check.
3. **Exponential backoff with full jitter on feed retries**, capped at eight
   intervals, so recovering resource servers do not return in lockstep onto a
   component that has just come back.

**Why not each alone.** A cap alone protects the commons by making RS-A refuse
traffic it had a perfectly good cached answer for — it converts an
infrastructure blip into a user-visible outage for no security gain. Serving
stale alone leaves the issuer unprotected for cache *misses* (new tokens still
introspect unboundedly) and gives up revocation freshness even when there is
ample budget to check properly. Jitter alone fixes only the recovery edge; the
outage itself still cascades. The order matters: spend real budget on real
checks, and fall back to bounded staleness only for the excess.

**The security trade, stated rather than defaulted into.** While serving
stale, a verifier is not seeing revocations, for at most `staleIfErrorMs`.
Two things bound that risk. During a **total** issuer outage nobody can revoke
anything either — the revoke endpoint is down — so the window cannot miss a
revocation *made during it*, only one made just before. During a **feed-only**
outage introspection still works and the budget is spent on real checks first,
so staleness applies only to the excess above the cap. If that is not
acceptable for your deployment, set `staleIfErrorMs: 0` and the verifier
returns 503 instead — availability traded back for freshness, explicitly.

### The resource server saturates before BroAuth does

Measured on a 16-core host with the load generator sharing it: **2,488 req/s
clean (p99 7.2 ms), 3,485 req/s clean (p99 7.1 ms)**. Asked for 6,000 req/s
it delivered 3,337 with the resource-server process pinned at ~181% CPU and
p99 collapsing to 10.5 s. **The true ceiling is UNKNOWN** — the generator and
the resource server saturate the same 16 cores together and cannot be
separated on this hardware. What is established is that BroAuth was never the
constraint: it saw 0.199 req/s throughout.

## Testing the verifiers

Nine real defects were found in these files by hand-run drills, several
security-relevant, and `cargo test --workspace` covered none of them - they
are not Rust. Two layers now do.

### Runs in CI, on every push

```bash
./scripts/check-verifier-tests.sh      # both suites, plus a run-shape guard
node --test examples/protected-api/test/verifier.test.mjs
python3 -m unittest discover -s examples/protected-api/test -v
```

14 Node and 11 Python tests against a stub issuer - no Docker, no database,
no wall-clock dependence. Every defect that can be reproduced in-process has a
test, and **each was confirmed to fail when its fix is reverted**: the
falsification pass reintroduced all nine one at a time and every corresponding
test went red.

The guard script exists for the same reason `check-policy-sandbox.sh` does. A
test runner catches a test that fails; it does not catch a suite that stops
existing, gets skipped, or discovers nothing. The guard asserts on the shape
of the run - minimum counts, zero skipped, zero todo - and was itself
falsified: skipping one Node test or deleting one Python test turns it red.

### The pre-release check, for anyone touching these files

```bash
./scripts/run-verifier-drills.sh
```

One command. It builds BroAuth from source, brings up the stack with the feed
enabled, mints a session pool, and runs all five stack drills, printing one
pass/fail line per guarantee:

```
  PASS  uncached revocation is immediate (0 requests accepted after revoke)
  PASS  cached revocation lands within the poll interval
  PASS  refresh supersession reaches a cached RS through the feed
  PASS  issuer outage surfaces as 503 (never 401, never 500)
  PASS  a feed outage does not cascade to an untouched resource server
```

These are not in CI and are not forced into it. They need a real database,
real OPAQUE logins, a real issuer to switch off, and real wall-clock
behaviour; several take a minute of deliberate waiting for a rate-limit window
to roll over. Making them deterministic in CI would mean weakening what they
actually test. Run them before releasing a change to any file in this
directory.

## What they do NOT check — your job

* **Scopes and roles.** You get `sub`. What `sub` may do is your application's
  decision.
* **Audience.** BroAuth access tokens are not audience-scoped, so a token
  minted for one resource server is accepted by another trusting the same
  issuer. Treat your services as one trust domain, or add your own layer.
* **TLS.** DPoP does not hide the token from anyone who can read the header.

## The replay store is process-local, and that is a real limitation

Both verifiers keep seen `jti` values in memory. Correct for one instance,
**wrong for several behind a load balancer** — a proof replayed against a
different instance would not be caught. Swap it for Redis or a database table
with a TTL before you run a second replica. BroAuth itself uses Postgres for
exactly this.

## Rust resource servers: what `broauth-token` actually gives you

`broauth-token` is a standalone crate — `ed25519-dalek`, `p256`, `base64`,
`hmac`, `serde`, `rand`. No database, no server, no `wasmtime`. Depend on it
by path or git (it is not on crates.io) and it does the cryptography:

```rust
use broauth_token::{access_token_hash, verify_dpop_proof};

// Parses the proof, rejects jku/x5u/crit and a non-`dpop+jwt` typ, checks
// `alg` together with the key type and curve (never alone), verifies the
// signature — Ed25519 and ES256 — and returns the RFC 7638 thumbprint of the
// key that signed it, plus htm, htu, iat, jti, ath as claimed.
let proof = verify_dpop_proof(dpop_header)?;
```

**That is the whole of it, and the boundary is tested rather than described.**
`crates/broauth-token/tests/dpop_tests.rs::crate_boundary` pins each of the
following by showing the crate happily accepting a proof that violates it, so
this list fails the build if it ever drifts from the code:

| The crate does NOT | Demonstrated by |
|---|---|
| check `iat` freshness | a day-old proof verifies |
| compare `htm`/`htu` to the request | a `DELETE https://not-your-server.example/admin` proof verifies |
| compare `ath` to the token you were given | a proof carrying another token's `ath` verifies |
| detect replay | the same proof verifies twice |
| know which key the token is bound to | a proof from an attacker's key verifies |

That last row is RFC 9449 §7.1's actual requirement and the reason
`/v1/oidc/introspect` exists. `verify_dpop_proof` returns a thumbprint of the
key that *signed the proof*. Whether the *token* is bound to that key is a
fact only the issuer holds. **A Rust resource server that stops at
`verify_dpop_proof` has authenticated nobody** — it has confirmed the caller
holds *a* key, which a stolen token plus a freshly generated key satisfies.

### For anything beyond that, port the Node or Python verifier

This directory used to carry a forty-line sketch of how to add caching in
Rust. It has been removed, because it was wrong in ways that matter: it told
you to invalidate when *"the feed has been unreachable for longer than one
interval"*, which is both the pre-fix staleness rule (the correct one measures
from the last **successful** poll) and the precise trigger of the fallback
cascade — a resource server following it would flood the issuer and shed other
services' traffic. Teaching a defect in a code comment is worse than not
teaching anything.

Of the nine defects found and fixed in the shipped verifiers, here is what a
Rust adopter assembling this themselves has to get right unaided:

| Defect | Covered by `broauth-token`? |
|---|---|
| 1. `jti` replay store that scans itself on every request | No — "your storage, your policy" |
| 2. Concurrent misses for one token not coalesced (30× amplification) | No |
| 3. Cache entries served past any age bound | No |
| 4. Feed staleness measured from the last failure, so it never fires | No |
| 5. A refused connection surfacing as `500` rather than `503` | No |
| 6. A `503` carrying `WWW-Authenticate: invalid_token` | No |
| 7. Cold start draining the whole feed instead of seeking to head | No |
| 8. No cap on your own introspection rate — the fallback cascade | No |
| 9. No bounded `stale-if-error` | No |

Six of those nine live in the caching-and-feed layer, which `broauth-token`
does not and should not contain: a crate that verifies signatures has no
business opening sockets, and adding `reqwest` would put a network dependency
into every consumer that wanted only the cryptography.

So the honest guidance is: **`dpop-verifier.mjs` and `verify_dpop.py` are the
reference implementations.** They are ~300 lines each, both covered by the
regression suites above, and every one of those nine defects has a test there
that fails if it returns. Port from a file that is tested, not from a table of
things to remember.

If you only need the uncached path — introspect on every request, immediate
revocation, no feed — that is genuinely small in Rust: `verify_dpop_proof`,
then compare `htm`, `htu`, `ath` and `iat`, keep `jti` in a store with a TTL,
`POST` to `/v1/oidc/introspect`, and require `active` plus
`cnf.jkt == proof.jkt`. Defects 2, 3, 4, 7, 8 and 9 cannot occur, because
there is no cache. Defects 1, 5 and 6 still can.

### Keeping the three implementations from drifting

All three read one shared corpus, `tests/fixtures/dpop-contract.json`, derived
case by case from [docs/DPOP_VERIFIER_CONTRACT.md](../../docs/DPOP_VERIFIER_CONTRACT.md).
31 cases: the stateless validation every implementation must agree on exactly
(Layer A), and the request-context checks only the verifiers can do (Layer B),
where the corpus records that `broauth-token` *accepts* them — that difference
is the crate boundary, encoded rather than hidden.

A drift then fails the runner belonging to whichever implementation moved, and
names the case. Falsified six ways: making Rust ignore `x5c`, making Rust
ignore a private key in the JWK, making Node ignore `crit`, making Python
ignore a private key, disabling Node's ES256 branch, and removing Python's
DER conversion each reddened exactly one runner and named the case.

Writing that contract found two divergences beyond the `x5c` one already
known, and neither was benign:

* **`broauth-token` did not enforce RFC 9449 §4.3 item 7** — *"The `jwk` JOSE
  Header Parameter does not contain a private key"*, a normative MUST that both
  other verifiers enforced. Not an attack anyone mounts on you: a proof
  carrying `d` leaks the **client's own** key, which is exactly why refusing it
  matters — a client that serialises its whole JWK has written its private key
  into every request and thence into logs and proxies, and rejecting the proof
  is how it finds out. Now enforced in all three.
* **`x5c` is harmonised.** All three reject it now. It is hardening beyond the
  RFC, not an RFC requirement — §4.3 mentions none of `jku`/`x5u`/`x5c`/`crit`
  — but the three must agree, and they now do.
* **ES256 was a capability difference, and it is now closed.** The server and
  `broauth-token` accepted ES256; these two verifiers were Ed25519-only, so an
  ES256 client authenticated against BroAuth successfully and was then refused
  by the resource-server file it had just been told to copy.

  The alternative was to narrow the server's advertised
  `dpop_signing_alg_values_supported` instead. That does not work, for a
  reason you can read in the library rather than argue about:
  `openid-client`'s `randomDPoPKeyPair()` is `generateKeyPair(alg ?? 'ES256')`
  — **ES256 is its default, and it is chosen without consulting the issuer's
  advertised algorithms at all.** Narrowing discovery would have left the trap
  fully armed for the most common client while advertising less than the
  server genuinely does.

  So both verifiers gained ES256, with the negatives that guard it (ES256 over
  an OKP key, `EdDSA` over an EC key, a P-384 key, a tampered signature, an EC
  `jwk` missing `y`), and the EC thumbprint variant — `{crv,kty,x,y}`, not
  `{crv,kty,x}`. `examples/protected-api/es256-drill.mjs` proves it live:
  `randomDPoPKeyPair()` called with **no argument**, so the default is what is
  under test, giving `ECDSA`/`P-256`, `token_type: dpop`, and **200** from the
  protected API. Discovery now advertises `["EdDSA", "Ed25519", "ES256"]` —
  every spelling the server accepts, where it previously omitted `Ed25519`,
  the one real clients emit.

  Two library differences to expect if you port this. WebCrypto verifies the
  raw R‖S signature JWS uses (RFC 7515 §3.4) directly; Python's `cryptography`
  wants DER, so the Python verifier converts. And ES256 needs `y` from the JWK
  and in the thumbprint — omitting it silently computes a different hash,
  which fails `cnf.jkt` comparison with no clue why.

## Adding a third language

The recipe is mechanical, and nothing in it is BroAuth-specific except the
introspection URL:

1. base64url-decode the three JWS segments.
2. Reject the header unless `typ` is `dpop+jwt`, `jwk` carries no `d`, and the
   header carries no `jku`/`x5u`/`x5c`/`crit`. Then accept exactly two
   `alg`/key pairings, **checking `alg` together with `kty` and `crv`, never
   alone**: `EdDSA` or `Ed25519` with an OKP `Ed25519` key, and `ES256` with an
   EC `P-256` key. Anything else — including `ES256` over an OKP key, or a
   P-384 key — is rejected outright, not reinterpreted as whichever branch
   parses.
3. Verify the signature over `header.payload` with that key. For ES256, the
   JWS signature is 64 bytes of raw R‖S (RFC 7515 §3.4): WebCrypto takes that
   directly, but OpenSSL-backed libraries — Python's `cryptography` among them
   — need it converted to DER first.
4. Compare `htm`, `htu`, `iat`, `jti`, `ath` as above.
5. `POST` the token to `/v1/oidc/introspect`; require `active`.
6. Compute the RFC 7638 thumbprint — `sha256` of `{"crv":...,"kty":...,"x":...}`
   for OKP keys and `{"crv":...,"kty":...,"x":...,"y":...}` for EC keys, with
   keys in exactly that order, no spaces, base64url without padding — and
   require it to equal `cnf.jkt`.

Step 6 is the one people get wrong: the canonical JSON has no whitespace and
its members are in lexicographic order, and any deviation changes the hash.
For EC keys `y` is part of it; omit it and you compute a hash that is merely
different, with nothing to tell you why `cnf.jkt` never matches.

Skipping ES256 is a defensible choice for a private resource server whose
clients you control — but if you do, say so where its callers will read it,
because the issuer accepts ES256 and their client library probably defaults
to it.
