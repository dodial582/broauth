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
token=<the access token>

{"active":true,"sub":"...","exp":1788...,"token_type":"DPoP",
 "cnf":{"jkt":"wuduTsuA3QpUXIu1Iwk9v6MUWn_2KxQVmueYh6kwGrI"}}
```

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
createVerifier({ issuer, cache: { feedToken, pollIntervalMs: 5000 } });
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

* **The feed is unreachable.** Cached entries stop being served once the feed
  has been down for longer than one poll interval. A cache you cannot
  invalidate is worse than no cache, so it degrades to introspecting rather
  than to trusting stale state.
* **The feed moved backwards** (`409 cursor_ahead_of_feed`, or
  `oldest_available` past your cursor). The whole cache is dropped and the
  cursor restarts at 0.

## Sizing the cached mode: the formula, and where it breaks

Everything below is measured against a live stack, not modelled. Reproduce
with `revocation-lag-drill.mjs` and the load harness described at the end.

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

**Measured constants**, one resource server, 1,655.7 protected req/s sustained
for 60 s, 100,030 requests, all `200`:

| Term | Predicted | Measured |
|---|---|---|
| `T / A` with T=19, A=6 s | 3.17 /s | **3.46 /s** |
| `R / P` with R=1, P=5 s | 0.20 /s | **0.199 /s** |
| **Total against BroAuth** | 3.37 /s | **3.66 /s** — against a 160 /s ceiling |

Protected-request latency at that rate: **p50 5.8 ms, p95 7.1 ms, p99 7.8 ms.**
With `maxAgeMs` unset the same run gives a cache hit ratio of **1.0**, zero
introspections, and **0.199 req/s** total — purely the feed poll.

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

Rearranged, `T/A + R/P < 160` is a three-way corner:

| Live tokens `T` | Cache cap `A` needed to fit alone | What that means |
|---|---|---|
| 1,000 | ≥ 6.3 s | any setting works |
| 10,000 | ≥ 63 s | a minute of non-feed staleness |
| 100,000 | **≥ 625 s (~10.4 min)** | and that leaves nothing for polling |

**At 100,000 live tokens a 60-second cache cap costs 1,667 introspections/s —
exactly what not caching at all costs at the same scale.** The cache buys you
nothing at that setting; the arithmetic is the same number by coincidence
worth noticing, because 100,000/60 and 1,667 req/s of uncached traffic are the
same load.

So, at 100k scale, pick one of:

* **Sub-minute staleness for *every* revocation** — then you are effectively
  uncached and need ~1,667 req/s of issuer capacity, 10× what a
  single-instance deployment has.
* **Bounded issuer load** — then `A` is minutes, and revocations the feed does
  not carry take minutes to take effect.
* **Fewer live tokens per resource server** — shard users across resource
  servers so each holds a fraction of `T`. This is the only option that
  escapes the trade rather than choosing a side of it.

Feed polling is the cheap term and rarely binds: at `P` = 5 s you can run
~800 resource servers before polling alone reaches 160 /s.

### The gap that makes `A` load-bearing

`A` matters far more than it should, because **the feed does not carry every
revocation.** BroAuth's refresh grant calls `SessionRepository::revoke_and_create`:
it revokes the old session, mints a new one, and writes **no**
`revocation_events` row. Only logout, account disable, credential revocation
and the admin paths write events.

Measured, and this is why `maxAgeMs` defaults to a finite value: with the cap
disabled, a caching resource server returned **`200` indefinitely** for a
token the issuer reported `active: false` — while the uncached path returned
`401` immediately. With `maxAgeMs` set to 6 s the same token was accepted at
+0 s and +2 s and refused from +4 s on.

So there are **two** revocation lags and you need both numbers:

| Revocation kind | Lag |
|---|---|
| Logout, account disable, credential revoke, admin action | ≤ `P` (feed) |
| **Everything else, including every token refresh** | ≤ `A` (cache cap) |

If BroAuth emitted a revocation event on refresh, `A` could safely be raised to
the access-token lifetime (3,600 s → `T/A` = 27.8 /s at 100k, comfortably
under the ceiling) and the second row would collapse into the first. That is a
server-side change, and it is the single highest-value follow-up for anyone
running the cached mode at scale.

### The resource server saturates before BroAuth does

Measured on a 16-core host with the load generator sharing it: **2,488 req/s
clean (p99 7.2 ms), 3,485 req/s clean (p99 7.1 ms)**. Asked for 6,000 req/s
it delivered 3,337 with the resource-server process pinned at ~181% CPU and
p99 collapsing to 10.5 s. **The true ceiling is UNKNOWN** — the generator and
the resource server saturate the same 16 cores together and cannot be
separated on this hardware. What is established is that BroAuth was never the
constraint: it saw 0.199 req/s throughout.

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

## Rust resource servers can skip most of this

`broauth-token` is a standalone crate — its dependencies are `ed25519-dalek`,
`p256`, `base64`, `hmac`, `serde`, `rand`. No database, no server, no
`wasmtime`. Depend on it by path or git (it is not on crates.io) and the proof
parsing and signature verification are done for you:

```rust
use broauth_token::{access_token_hash, verify_dpop_proof};

// Returns htm, htu, iat, jti, jkt, ath - signature already verified,
// including the ES256 path that mainstream DPoP clients default to.
let proof = verify_dpop_proof(dpop_header)?;

if proof.htm != method { /* reject */ }
if proof.htu != format!("{my_origin}{path}") { /* reject */ }
if proof.ath.as_deref() != Some(&access_token_hash(access_token)) { /* reject */ }
// freshness on proof.iat, replay on proof.jti - your storage, your policy

// Then the one thing the crate cannot do for you: ask the issuer what key
// this token is bound to, and compare against proof.jkt.
```

What it deliberately does not do is freshness, replay, or the `cnf` lookup —
those are policy and I/O, and the crate's own docs say so. The two files in
this directory show what that policy looks like end to end.

**Caching in Rust is yours to add, deliberately.** `broauth-token` has no HTTP
client and no async runtime, and it should not gain one: a crate that verifies
signatures has no business opening sockets, and adding `reqwest` to it would
put a network dependency into every consumer that only wanted the crypto. So
there is no `cache: ...` switch to flip here. The shape is the same as the two
verifiers in this directory, and it is about forty lines:

```rust
// A map from access token -> (sub, jkt, exp), plus a cursor.
// One task polls GET /v1/oidc/revocations?since={cursor} on your interval:
//   - 409 cursor_ahead_of_feed  -> clear the map, reset cursor to 0
//   - oldest_available > cursor+1 -> clear the map, reset cursor to 0
//   - otherwise, for each event, drop every entry whose sub == subject_id,
//     then cursor = next_since; if has_more, poll again immediately.
// On each request: if the feed has been unreachable for longer than one
// interval, ignore the cache and introspect - a cache you cannot invalidate
// is worse than no cache.
```

Read `dpop-verifier.mjs`'s cache block first; it is the same algorithm with
the failure modes already worked out.

## Adding a third language

The recipe is mechanical, and nothing in it is BroAuth-specific except the
introspection URL:

1. base64url-decode the three JWS segments.
2. Reject the header unless `typ` is `dpop+jwt`, `alg` is `EdDSA`/`Ed25519`,
   and `jwk` is a public OKP Ed25519 key with no `jku`/`x5u`/`x5c`/`crit`.
3. Verify the Ed25519 signature over `header.payload`.
4. Compare `htm`, `htu`, `iat`, `jti`, `ath` as above.
5. `POST` the token to `/v1/oidc/introspect`; require `active`.
6. Compute the RFC 7638 thumbprint — `sha256` of
   `{"crv":...,"kty":...,"x":...}` with keys in exactly that order, no spaces,
   base64url without padding — and require it to equal `cnf.jkt`.

Step 6 is the one people get wrong: the canonical JSON has no whitespace and
its members are in lexicographic order, and any deviation changes the hash.
