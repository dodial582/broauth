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
