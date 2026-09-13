# Access token format: opaque handle or signed JWT

**Status: decided, and the recommendation has since been implemented.** The
analysis below is what the decision was made on; §8 records what was built and
what it measured. JWT mode was **not** built and is not planned.

**Recommendation in one line: keep opaque-only, and fix the two things that
actually hurt** - the rate-limit tier that capped a resource server at 1.67
requests per second, and the absence of a revocation feed. Both are now done.
Reasoning below.

---

## 1. The trade, in one paragraph

BroAuth's access token today is an opaque handle: the string in
`access_token` is a session id, and a resource server learns anything about it
by asking BroAuth. That makes revocation immediate - the session row is
checked on every request, so a logout or an admin disable takes effect on the
very next call - and it makes every protected request to *your* API depend on
a call to BroAuth. The alternative is a signed JWT carrying `cnf.jkt`, which
any service can validate offline with a public key: no call, no coupling, no
per-request dependency - but revocation stops being immediate, because a token
that validates offline keeps validating until it expires. That is the whole
trade: **immediate revocation and coupling, or offline validation and a
revocation window.** Everything else is detail.

---

## 2. What the specs actually require

Fetched and quoted, not recalled.

### RFC 9449 (DPoP) §6 - both mechanisms are normative

> Resource servers MUST be able to reliably identify whether an access token
> is DPoP-bound and ascertain sufficient information to verify the binding to
> the public key of the DPoP proof (see Section 7.1). Such a binding is
> accomplished by associating the public key with the token in a way that can
> be accessed by the protected resource, **such as embedding the JWK hash in
> the issued access token directly, using the syntax described in Section 6.1,
> or through token introspection as described in Section 6.2.**

This settles a question that was open when the introspection endpoint was
built: **BroAuth's current design is not a deviation from the spec.** §6.1
(JWT with `cnf.jkt`) and §6.2 (introspection) are presented as alternatives,
not as a preferred mechanism and a fallback.

§6.1 defines the JWT form - `cnf.jkt` is the base64url SHA-256 JWK Thumbprint
(RFC 7638) of the bound public key:

> ```json
> {"sub":"someone@example.com","iss":"https://server.example.com",
>  "nbf":1562262611,"exp":1562266216,
>  "cnf":{"jkt":"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}}
> ```

§6.2 defines the introspection form, and describes precisely what BroAuth
implements:

> For a DPoP-bound access token, the hash of the public key to which the token
> is bound is conveyed to the protected resource as metainformation in a token
> introspection response. The hash is conveyed using the same `cnf` content
> with `jkt` member structure [...] **as a top-level member of the
> introspection response JSON.** Note that the resource server does not send a
> DPoP proof with the introspection request, and the authorization server does
> not validate an access token's DPoP binding at the introspection endpoint.
> Rather, **the resource server uses the data of the introspection response to
> validate the access token binding itself locally.** [...] If the
> `token_type` member is included in the introspection response, it MUST
> contain the value `DPoP`.

BroAuth's `/v1/oidc/introspect` returns top-level `cnf.jkt` and
`token_type: "DPoP"`, and the shipped verifiers do the comparison locally.
That is §6.2 as written.

§7.1 states the resource server's obligation either way:

> For such an access token, a resource server MUST check that a DPoP proof was
> also received in the DPoP header field of the HTTP request, check the DPoP
> proof according to the rules in Section 4.3, and **check that the public key
> of the DPoP proof matches the public key to which the access token is bound
> per Section 6.**

### RFC 9700 (OAuth 2.0 Security BCP) - format is not mandated; audience is

§2.2.1 requires sender-constraining, which BroAuth does:

> Authorization and resource servers SHOULD use mechanisms for
> sender-constraining access tokens, such as mutual TLS for OAuth 2.0
> [RFC8705] or OAuth 2.0 Demonstrating Proof of Possession (DPoP) [RFC9449]
> [...] to prevent misuse of stolen and leaked access tokens.

§2.3 asks for something BroAuth does **not** do, in either mode:

> In particular, access tokens SHOULD be audience-restricted to a specific
> resource server or, if that is not feasible, to a small set of resource
> servers. [...] The `aud` claim as defined in [RFC9068] MAY be used to
> audience-restrict access tokens.

The BCP nowhere mandates a token format. It does not prefer JWTs, and it does
not prefer handles. **The audience gap is real and is independent of this
decision** - though a JWT mode would make `aud` the natural place to fix it,
while the opaque mode would need an `aud` member in the introspection
response.

### How the large providers resolve it

**Microsoft** tried the obvious thing first and rejected it, in their own
words:

> Microsoft experimented with the "blunt object" approach of reduced token
> lifetimes but found they **degrade user experiences and reliability without
> eliminating risks.**

Their answer is Continuous Access Evaluation, built on the OpenID Continuous
Access Evaluation Profile - a push channel from issuer to resource server, not
a per-request pull. And even so:

> The goal for critical event evaluation is for response to be near real time,
> but **latency of up to 15 minutes might be observed** because of event
> propagation time.

That is the state of the art for JWT revocation at the largest identity
provider in the world: an engineered event channel, and still up to a quarter
of an hour. It is worth holding that number next to BroAuth's current
revocation latency, which is one request.

**Okta** offers both, and notes that its org authorization server's tokens are
to be treated as handles:

> There are two ways to verify a token: locally or remotely with Okta. [...]
> Consider these access tokens as opaque strings because their content is
> subject to change at any time.

**Auth0**'s published JWT denylist pattern reintroduces a per-request lookup
against a revoked-token store, with caching recommended to "avoid the DB trips
altogether" - which is the same amortization argument made in §7 below,
arrived at from the JWT side.

The honest summary: **there is no industry consensus that JWT access tokens
are correct.** There is a consensus that if you use them, you need a separate
revocation channel, and that channel will not be instant.

---

## 3. Measured, not estimated

Measured live against the bound image
`sha256:7da782d171beed49db8c5557f76678653e044aef1218e335c0ca10de80d0565c`,
300 sequential samples after 50 warmup iterations, from a resource server's
position in the request path.

| | p50 | p95 | p99 | max |
|---|---|---|---|---|
| Local verification (crypto only: Ed25519 verify + 2 SHA-256) | 0.310 ms | 0.437 ms | 0.894 ms | 1.530 ms |
| **Introspection round trip** | **1.695 ms** | **2.556 ms** | **4.703 ms** | **6.294 ms** |
| Total added per protected request | 2.021 ms | 2.974 ms | 5.071 ms | 6.752 ms |

**Read the caveat before quoting these.** This is loopback, same host, warm
connection, an unloaded single-instance Postgres. A resource server in another
availability zone adds a network round trip that will dominate every number in
that table. These figures are a floor, not a typical deployment.

**The number that actually matters is not in that table.** The measurement
initially failed with HTTP 429. `/v1/oidc/introspect` is in `api_routes` and
therefore on the default tier: `DEFAULT_RATE_LIMIT = 100` per
`DEFAULT_RATE_WINDOW_SECONDS = 60`, bucketed on
`{tier}:{matched_path}:{client_ip}`. A resource server calls from one IP, so
it gets one bucket:

> **1.67 introspections per second, per resource server.**

The codebase already names that figure, in a warning about a different
deployment hazard (`rate_limit.rs:203`). As shipped, a resource server doing
one introspection per protected request is throttled at under two requests per
second. **This, not latency, is what makes the current design unusable at any
real traffic level** - and it is a tier assignment, not an architecture.

---

## 4. What breaks in this codebase if the token becomes a JWT

Enumerated from the code, not from memory.

**The token is produced in exactly two places**, both in
`routes/oidc/token.rs` - `access_token: session_id.to_string()` at lines 235
(authorization_code) and 360 (refresh_token).

**The token is consumed in exactly one place.** This is the good news, and it
is better than expected. `dpop.rs:151` is the single choke point:

```rust
let session_id: Uuid = access_token.parse().map_err(|_| ServerError::DpopInvalid)?;
let session = sessions.find_active_by_id(session_id).await?.ok_or(ServerError::DpopInvalid)?;
if session.dpop_jkt != verified.jkt { return Err(ServerError::DpopInvalid); }
```

Everything authenticated in BroAuth goes through the `AuthenticatedSession`
extractor, which yields `{ user_id, session_id }`. Nothing else parses the
access token. So the changeset is narrower than the framing suggested - but
the *consequences* fan out to every consumer of that struct:

| Consumer | Needs | Survives a JWT? |
|---|---|---|
| `routes/session.rs:25` `revoke_token` | `session_id` - calls `sessions.revoke(session.session_id)` | Needs a `sid` claim; the revoke itself still writes a row, but the row no longer gates anything |
| `routes/session.rs:60` `get_me` | `user_id` | Yes |
| `routes/session.rs:91` `delete_me` | `user_id`, then `revoke_all_for_user` x3 | Revokes nothing effective until TTL |
| `routes/oidc/userinfo.rs:33` | `user_id` | Yes |
| `routes/totp.rs:45`, `:91` | `user_id` | Yes |
| `routes/recovery.rs:52` | `user_id` | Yes |
| `routes/oidc/authorize.rs:195` | `user_id` | Yes |
| `routes/admin.rs:83-99` account disable | `revoke_all_for_user` on sessions, browser sessions, refresh tokens | **Breaks.** A disabled account keeps working until every issued JWT expires |
| `routes/oidc/introspect.rs` | parses the token as a session id | Needs a second code path |
| Policy layer - **three** call sites: `session.rs:29` (`/v1/token/revoke`), `:66` (`/v1/me` GET), `:93` (`/v1/me` DELETE) | only `session.user_id` | Yes - the policy layer is indifferent to token format |

The unique index `idx_sessions_dpop_jkt ON sessions (dpop_jkt) WHERE
revoked_at IS NULL` also assumes a live session row per bound key; a JWT mode
that stopped writing session rows would silently drop that constraint.

**The real breakage is not parsing. It is that `find_active_by_id` filters
`revoked_at IS NULL AND expires_at > now()` on every single request, and that
one clause is the entire revocation mechanism.** Remove the per-request lookup
and revocation becomes advisory.

---

## 5. Does revocation still work, and how fast?

With a JWT and nothing else: **no, not until TTL expiry.** Logout, `delete_me`,
admin disable, and credential revocation would all become "effective within
the token lifetime" rather than "effective on the next request".

What TTL makes that acceptable depends on what you think an attacker does with
a stolen token in the window - but note the token is DPoP-bound, so an attacker
who has the token and not the key cannot use it at all. The window matters for
*deliberate* revocation: a fired employee, a disabled account, a compromised
device whose key the attacker *does* hold. For those, 15 minutes is a long
time and 5 minutes is still a long time. Microsoft's own finding, quoted
above, is that shortening the TTL degrades reliability without eliminating the
risk.

**BroAuth already has the mechanism that would narrow this window, and it is
not wired to anything.** `migrations/0005_revocation_events.sql`, extended by
`0012`:

```sql
CREATE TABLE revocation_events (
    sequence_number  BIGSERIAL PRIMARY KEY,
    event_type       TEXT NOT NULL,   -- logout, device_revoked,
                                      -- credential_revoked, account_disabled,
                                      -- account_recovered
    subject_id       UUID NOT NULL,
    occurred_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    set_payload      JSONB NOT NULL
);
```

A monotonic sequence of Security Event Tokens, keyed by subject, **already
populated** in the live database (`logout` 6, `account_disabled` 5,
`credential_revoked` 4, `account_recovered` 1 at the time of writing) and
written by `repository/revocation_events.rs`, `routes/recovery.rs:242`, and
the admin paths. It is exposed on **no route** - `grep` for it in
`routes/mod.rs` returns nothing.

This is the same shape as the CAEP feed Microsoft built CAE on. A resource
server that polls `?since=<sequence_number>` every N seconds and keeps a local
subject denylist gets **bounded** revocation lag of N seconds, amortized over
every request rather than paid per request. That is strictly better than a
JWT's TTL window, and it does not require a second token format.

---

## 6. Can both modes coexist, chosen by config?

**Yes, and there is precedent.** `BROAUTH_SIGNING_ALG=RS256` (`config.rs:129`)
is an additive opt-in: unset or `EdDSA` is the default, `RS256` adds a second
signing key and advertises a second algorithm in discovery without removing
the first. A `BROAUTH_ACCESS_TOKEN_FORMAT=jwt` switch could follow the same
pattern, and FROST Ed25519 signing already exists for ID tokens, so the
signing path would be reused rather than invented.

The smallest honest implementation would be:

1. A `sid` claim carrying the session id, so `revoke_token` and the session
   row keep working.
2. `cnf.jkt` per RFC 9449 §6.1, `aud` per RFC 9700 §2.3 while you are there.
3. `dpop.rs` branches on format: parse-as-UUID or verify-as-JWT.
4. `introspect.rs` gains a second path.
5. The revocation feed from §5, because without it JWT mode is a downgrade.

**But "can" is not "should", and the honest objection is this:** two token
formats means two validation paths, two ways to get `cnf.jkt` wrong, and a
config flag whose two settings have materially different security properties.
In a system whose readiness gate is `NO-GO - audit` and which has had no
external review, adding a second security-critical code path buys ~2 ms of
measured latency and costs an auditor a second thing to get right. The
`BROAUTH_SIGNING_ALG` precedent is a weaker analogy than it looks: RS256 adds
an algorithm to an existing, single validation path. This would add a path.

---

## 7. Recommendation

**Keep opaque-only. Do not build JWT mode. Fix the two things that are
actually broken.**

This is a third option, not one of the two in the framing, and it is chosen
because the measurement moved the problem. The stated barrier was latency, and
latency turns out to be **1.7 ms at p50** - not the reason anyone would walk
away. The reasons that survive contact with evidence are:

**(a) The rate-limit tier, which is a defect.** 1.67 introspections per second
per resource server makes the documented, shipped, worked-example integration
path unusable above toy traffic. This is a tier assignment on one route. It
needs its own tier with a limit set for a trusted first-party caller, and it
needs to be said out loud that an unauthenticated endpoint on a generous tier
is a different exposure calculation than the one recorded in
`PRODUCT_READINESS` §3.10 - which is an argument for authenticating
introspection for confidential clients, not for a JWT.

**(b) The absence of a revocation feed, which is a missing feature on a table
that already exists and is already populated.** Exposing `revocation_events`
as a `?since=` cursor endpoint lets a resource server cache introspection
results for N seconds with a *bounded, known* revocation lag, converting the
1:1 traffic coupling into one poll per N seconds. This is the piece that
actually closes the adoption barrier, and it is smaller than JWT mode.

Doing (a) and (b) leaves BroAuth with something a JWT provider structurally
cannot offer: **revocation latency you configure, down to zero.** That is the
product position. Trading it for offline validation would be trading away the
reason the opaque design was chosen, to solve a 1.7 ms problem.

### What this recommendation does not solve

State it plainly, because these do not go away:

* **The hard availability dependency remains.** With caching it degrades
  gracefully rather than immediately - a resource server can serve from cache
  through a short BroAuth outage - but a long outage still stops
  authenticated traffic once caches expire. A JWT deployment survives an
  issuer outage entirely, and no amount of caching matches that.
* **Audience restriction** (RFC 9700 §2.3) is implemented for opaque mode
  (2026-09-13, `docs/DESIGN_DELTA.md` #153): clients name the resource server
  with RFC 8707 `resource`, the audience is fixed on the authorization code,
  session and refresh token, introspection reports `aud`, and both reference
  verifiers require their own audience and refuse any other. A future JWT mode
  would need the same `aud` claim in the token itself.
* **Offline and air-gapped resource servers remain impossible.** If someone
  needs to validate a token with no network path to BroAuth, opaque cannot do
  it at any latency. That is a real disqualifier for a real class of adopter,
  and it is the strongest argument for eventually building JWT mode.
* **Caching reintroduces a revocation window.** Bounded and configurable, but
  not zero. A deployment that sets the cache TTL to zero pays the full
  per-request cost and gets the full immediate-revocation guarantee; that
  choice belongs to the operator, and the default should be zero.

### If this recommendation is rejected

If offline validation is required - because an adopter needs air-gapped
resource servers, or because the availability coupling is judged
unacceptable - then §6's five-step changeset is the shape of it, and step 5
(the revocation feed) is not optional. A JWT mode without a revocation channel
would be a downgrade shipped as a feature.


---

## 8. What was built, and what it measured

The recommendation in §7 was accepted and implemented. JWT mode was not built.

**Step 1 - the rate-limit tier.** A fifth tier, `rate_limit::machine_tier`,
covers the routes a resource server calls on its own behalf.
`MACHINE_RATE_LIMIT` is 9,000/60s = 150 req/s per resource server, chosen to
sit just under the default `service_cheap_refill_per_second` (160/s) so one
resource server reaches real sustained capacity while the global token bucket
resolves contention between several. The reasoning - why not raise
`DEFAULT_RATE_LIMIT`, why a loose per-IP budget is defensible on this route
and nowhere else, and why this does not contradict the per-IP fairness hazard
documented on `RateLimitConfig` - is written on the constant.

**Step 2 - the revocation feed.** `GET /v1/oidc/revocations?since=<cursor>`,
exposing the `revocation_events` log. Gated on `BROAUTH_REVOCATION_FEED_TOKEN`
and **404 when unset**: it is a bulk disclosure of which subjects were revoked
and when, so a deployment that never asked for it should not advertise it.
Cursor semantics for gaps, falling behind retention, and a feed that moved
backwards are specified on the module, because each of those fails unsafely if
a consumer guesses.

**Step 3 - optional caching.** Node and Python verifiers cache introspection
and poll the feed. Off by default; the immediate-revocation guarantee belongs
to the uncached path. Rust deliberately gets a written recipe instead of a
switch: `broauth-token` has no HTTP client and should not gain one.

**Step 4 - the measurements.** Full chain, real resource server, live stack:

| | Measured |
|---|---|
| Sustained protected-request throughput | **117 req/s, 2,401 requests, 0× 429**, p50 7.5 ms, p99 12.8 ms |
| Revocation lag, uncached | **11.8 ms**, 0 requests accepted after revocation |
| Revocation lag, 1 s poll | 892 / 402 / 901 ms; 2 / 1 / 2 requests accepted |
| Revocation lag, 5 s poll | 2,896 ms; 6 requests accepted |

Reproduce with `examples/protected-api/revocation-lag-drill.mjs`.

**Step 4b - the cached path under 100k-scale load.** The machine-tier work
established that per-request introspection cannot reach the ~1,667 req/s a
100k-session deployment implies, because the global "cheap" bucket refills at
160/s. Caching is what closes that, and it has now been measured rather than
assumed:

| | Measured |
|---|---|
| Protected traffic served, cached | **1,655.7 req/s for 60 s, 100,030 requests, all 200** |
| Load that put on BroAuth | **0.199 req/s** - the feed poll, nothing else |
| Cache hit ratio | **1.0** (zero introspections in steady state) |
| Protected-request latency | p50 5.8 ms, p95 7.1 ms, p99 7.8 ms |
| Uncached ceiling | clean at **160 req/s**, failing at 200 |
| Uncached at 1,667 req/s | **48,243 of 50,220 requests failed** (96%), 1,668 introspections/s |

Issuer load in the cached mode is `T/A + R/P` and contains no request-rate
term at all. The full envelope, the measured constants, the three-way corner
at 100k live tokens, and the two separate revocation lags are in
[examples/protected-api/README.md](../examples/protected-api/README.md#sizing-the-cached-mode-the-formula-and-where-it-breaks).

Three defects were found by running this and are fixed in the verifiers: an
O(n)-per-request replay-store sweep that made cost grow with elapsed time, a
missing single-flight that turned one cache expiry into ~30 introspections,
and unbounded cache entry age that let a revoked token be accepted forever.

**Step 4c - the root cause of that third one, fixed in the server.** Capping
cache entry age bounded the symptom; the cause was that
`SessionRepository::revoke_and_create` - the refresh grant's path, and the
most frequent way a session stops being valid - revoked the old session and
wrote no `revocation_events` row. Migration 0023 adds a `session_superseded`
event type and the write now happens **inside the same transaction as the
revocation**, because an event written outside it can be lost after the revoke
commits, or land before it and let a consumer re-cache a dead token; either
way the feed would lie about the database. It is its own event type rather
than a reused `logout` so a consumer can distinguish routine rotation from a
security revocation.

Measured with the cache age cap **disabled**, so only the feed could act,
driving a real `refresh_token` grant: the caching resource server refused the
superseded token after **3,876 ms** against a 5,000 ms poll interval, having
accepted 9 requests; the uncached control refused after **14.1 ms** having
accepted none. Before the fix the same scenario returned `200` indefinitely.

That moves the cache age cap from load-bearing to backstop, so its default is
now the access-token lifetime (3,600 s) instead of tens of seconds. Re-measured
at that default: **1,658.6 req/s of protected traffic served for 0.381 req/s
of load on BroAuth**, hit ratio 0.9991, p99 7.1 ms. At 100,000 live tokens the
revalidation term is 27.8/s rather than the 1,667/s a 60-second cap would
cost, which leaves room for roughly 660 resource servers instead of ~16.

**What did not change.** Every item in §7's "what this recommendation does not
solve" still stands: the availability coupling is structural, offline and
air-gapped resource servers remain impossible at any latency, audience
restriction is still missing, and caching still reintroduces a bounded window
by construction. Those are now the whole of the remaining case for JWT mode,
and §6's changeset is what building it would take.
