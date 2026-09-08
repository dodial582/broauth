// A DPoP-bound access token verifier for a BroAuth-protected resource server.
//
// LIFT THIS FILE. It is dependency-free (Node's built-in webcrypto only) and
// is the whole of what a resource server needs. It is written to be copied
// into your own service, not imported from here.
//
//   import { createVerifier } from "./dpop-verifier.mjs";
//   const verify = createVerifier({ issuer: "http://localhost:8080" });
//   const { sub, jkt } = await verify({
//     method: req.method,
//     url: "http://localhost:4000" + req.url,   // the URL THIS server was reached at
//     authorization: req.headers.authorization,
//     dpop: req.headers.dpop,
//   });
//
// ---------------------------------------------------------------------------
// WHAT THIS CHECKS  (RFC 9449 §7.1, in order)
// ---------------------------------------------------------------------------
//   1. `Authorization: DPoP <token>` is present and well-formed.
//   2. The `DPoP` header is a compact JWS with a strict header: `typ` is
//      `dpop+jwt`, `alg` is `EdDSA` or `Ed25519` (both spellings are in
//      real-world use for the same algorithm), and a public `jwk` is
//      embedded. Any of
//      `jku`, `x5u`, `x5c`, `crit` is rejected outright - those are the
//      levers an attacker uses to make you fetch or trust a key of their
//      choosing.
//   3. The JWS signature verifies against that embedded key.
//   4. `htm` equals the request method.
//   5. `htu` equals this request's scheme+authority+path, with query and
//      fragment removed. Compared against the URL YOU say you were reached
//      at, never against a Host header the caller controls.
//   6. `iat` is within `maxAgeSeconds` and not in the future.
//   7. `jti` has not been seen before (replay).
//   8. `ath` equals base64url(SHA-256(access token)) - this is what binds
//      the proof to THIS token rather than any token the key can sign for.
//   9. The token is introspected at the issuer (RFC 7662). It must be
//      `active`, and its `cnf.jkt` must equal the RFC 7638 thumbprint of the
//      key that signed the proof. Without this step the proof only shows the
//      caller holds *a* key, not *the* key the token was issued to.
//
// ---------------------------------------------------------------------------
// WHAT THIS DOES NOT CHECK - your job, not this module's
// ---------------------------------------------------------------------------
//   * Scopes, roles, or any authorization beyond "this is a live token held
//     by its rightful owner". `sub` is returned; deciding what `sub` may do
//     is your application's business.
//   * Audience restriction. BroAuth's access token is not audience-scoped,
//     so a token minted for one resource server is accepted by another that
//     trusts the same issuer. If you run several, treat them as one trust
//     domain or add your own audience layer.
//   * TLS. Run this behind HTTPS; DPoP does not protect against a passive
//     observer who can read the Authorization header.
//
// ---------------------------------------------------------------------------
// THE REPLAY STORE IS IN-MEMORY, AND THAT IS A REAL LIMITATION
// ---------------------------------------------------------------------------
// `jti` values are held in a Map in this process. That is correct for a
// single instance and WRONG for several behind a load balancer: a proof
// replayed against a different instance would not be caught. Swap
// `seenJti` for Redis or a database table with a TTL before running more
// than one replica. BroAuth itself uses Postgres for exactly this reason.
import { webcrypto } from "node:crypto";

const b64uToBytes = (s) =>
  Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");
const bytesToB64u = (b) => Buffer.from(b).toString("base64url");

async function sha256(bytes) {
  return new Uint8Array(await webcrypto.subtle.digest("SHA-256", bytes));
}

/** RFC 7638 thumbprint of an OKP JWK: canonical JSON, lexicographic keys. */
async function jwkThumbprint(jwk) {
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  return bytesToB64u(await sha256(Buffer.from(canonical, "utf8")));
}

export class DpopError extends Error {
  constructor(message, status = 401) {
    super(message);
    this.status = status;
  }
}

export function createVerifier({
  issuer,
  maxAgeSeconds = 60,
  seenJti = new Map(),
  fetchImpl = fetch,
  // OPTIONAL. Omit it and every request introspects: that is the default, and
  // the immediate-revocation guarantee belongs to that path alone. Supply it
  // and introspection results are cached, with the revocation feed polled to
  // invalidate them.
  //
  //   cache: { feedToken: "...", pollIntervalMs: 5000, maxAgeMs: 30000 }
  //
  // TWO different lags, and you need both numbers:
  //
  //   * For revocations the FEED CARRIES (logout, account disable, credential
  //     revocation, admin actions): lag <= pollIntervalMs.
  //
  //   * For every other way a session stops being valid: lag <= maxAgeMs,
  //     because that is the only thing that expires the entry. This is not
  //     hypothetical. BroAuth's refresh grant calls `revoke_and_create` - it
  //     revokes the old session and mints a new one - and writes NO
  //     revocation_events row. Measured: with no maxAgeMs, a caching resource
  //     server kept returning 200 for a token the issuer reported
  //     `active: false`, indefinitely, while the uncached path returned 401
  //     immediately. maxAgeMs is what bounds that.
  //
  // maxAgeMs is therefore a hard cap on staleness and it costs issuer load:
  // every cached token is re-introspected once per maxAgeMs, so a deployment
  // holding T live tokens generates T/maxAgeMs introspections per second on
  // top of the feed polling. See the sizing section of this directory's
  // README - at 100,000 live tokens that term dominates everything else.
  cache = null,
} = {}) {
  if (!issuer) throw new Error("createVerifier requires an issuer");

  // Bounded so a long-running process cannot be grown without limit by an
  // attacker who simply keeps sending fresh proofs.
  //
  // The sweep stops at the first entry that has NOT expired, which makes it
  // amortized O(1) rather than O(n) per request. That is sound because a Map
  // iterates in insertion order and every entry is inserted with the same
  // fixed `maxAgeSeconds` offset from a non-decreasing clock, so expiry times
  // are non-decreasing in insertion order: once one entry is live, every
  // later one is too.
  //
  // This is not a micro-optimisation. Sweeping the whole map per request made
  // per-request cost grow with elapsed time - measured at 1,667 req/s, the
  // resource server's CPU climbed 82% -> 96% over 60 seconds at a CONSTANT
  // request rate, and the process eventually stopped keeping up. A DPoP
  // replay store holds `rate x maxAgeSeconds` entries, which is 100,000 at
  // this rate, so the naive sweep is 167 million comparisons a second.
  function rememberJti(jti, now) {
    for (const [k, exp] of seenJti) {
      if (exp > now) break;
      seenJti.delete(k);
    }
    if (seenJti.has(jti)) return false;
    seenJti.set(jti, now + maxAgeSeconds);
    return true;
  }

  // ---------------------------------------------------------------------
  // Optional introspection cache, invalidated by the revocation feed.
  // ---------------------------------------------------------------------
  const entries = new Map(); // accessToken -> { sub, jkt, exp, cachedAt }
  // Single-flight. Without it, every concurrent request holding a token whose
  // entry has just expired introspects independently, so one expiry turns
  // into as many issuer calls as you have in-flight requests for that token.
  // Measured: 20 tokens on a 6s cap at 1,656 req/s produced 100.3
  // introspections/s where the arithmetic says 20/6 = 3.3, a 30x
  // amplification, and the resulting bursts blew through the service
  // protection bucket and returned 5,000 user-visible failures - even though
  // the AVERAGE was comfortably under the ceiling. Coalescing concurrent
  // misses for the same token is not an optimisation here; it is what makes
  // the sizing arithmetic in the README true.
  const inflight = new Map(); // accessToken -> Promise<introspection result>
  // Counters, so an operator can size this rather than guess. The cache hit
  // ratio is the whole economics of the cached mode: it is what turns N
  // protected requests per second into far fewer introspections per second
  // against the issuer.
  const stats = {
    verified: 0,
    introspections: 0,
    introspectionsCoalesced: 0,
    cacheHits: 0,
    feedPolls: 0,
    feedEvents: 0,
    feedPollErrors: 0,
  };
  let revokedSince = 0;
  // A fresh consumer has an empty cache, so feed history can invalidate
  // nothing and draining it is pure waste. Measured against a 24h feed at the
  // documented target: 1,778 requests in 6.2 s before the issuer's shared
  // service-protection bucket shed us with 429, for 1.78M events we had no
  // use for - and that bucket is global, so a restarting resource server
  // degrades everyone else. Seek to the head instead, once, then poll
  // normally. `since=0` stays correct for a REBUILD, where the cache was
  // dropped and we must not miss anything after that point.
  let seekedToHead = false;
  let pollTimer = null;
  let lastPollError = null;
  // When the feed was last known GOOD. The staleness check below must key on
  // this, not on the last failure: a failing poll refreshes the failure
  // timestamp every interval, so "time since last error" never grows and the
  // cache is served forever through an outage. That was a real defect,
  // measured - through a 30s feed outage this verifier served 1,488 cached
  // entries and made 7 introspections, while its own comments claimed it had
  // stopped trusting the cache.
  let lastGoodPollAt = Date.now();

  function dropSubject(sub) {
    for (const [token, e] of entries) if (e.sub === sub) entries.delete(token);
  }

  async function pollFeed() {
    stats.feedPolls++;
    try {
      if (!seekedToHead) {
        const probe = await fetchImpl(
          `${issuer}/v1/oidc/revocations?since=0&limit=1`,
          { headers: { Authorization: `Bearer ${cache.feedToken}` } },
        );
        if (probe.ok) {
          const head = await probe.json();
          // null when the feed is empty; 0 is then the correct cursor.
          revokedSince = head.newest_available ?? 0;
          seekedToHead = true;
          lastPollError = null;
        lastGoodPollAt = Date.now();
          return;
        }
        // Fall through to the normal path, which handles 404/409/errors.
      }
      const res = await fetchImpl(
        `${issuer}/v1/oidc/revocations?since=${revokedSince}&limit=1000`,
        { headers: { Authorization: `Bearer ${cache.feedToken}` } },
      );
      if (res.status === 409) {
        // The feed moved backwards: restored from a backup older than our
        // cursor. Everything we hold may be stale in the unsafe direction.
        entries.clear();
        revokedSince = 0;
        // Deliberately NOT re-seeking to head: the cache was just dropped, so
        // from here on every event matters and must be read in order.
        seekedToHead = true;
        lastPollError = null;
        lastGoodPollAt = Date.now();
        return;
      }
      if (res.status === 404) {
        throw new Error(
          "revocation feed is not enabled on this issuer - set " +
            "BROAUTH_REVOCATION_FEED_TOKEN there, or stop passing `cache`",
        );
      }
      if (!res.ok) throw new Error(`feed poll failed: HTTP ${res.status}`);
      const body = await res.json();
      // We fell behind whatever the issuer still retains.
      if (body.oldest_available != null && body.oldest_available > revokedSince + 1) {
        entries.clear();
        revokedSince = 0;
        return;
      }
      stats.feedEvents += body.events.length;
      for (const e of body.events) dropSubject(e.subject_id);
      revokedSince = body.next_since;
      lastPollError = null;
      lastGoodPollAt = Date.now();
      // A full page means there is more waiting; drain it now rather than
      // sitting on stale entries until the next tick.
      if (body.has_more) await pollFeed();
    } catch (e) {
      // Record and keep the cache: a feed outage must not take the resource
      // server down with it. But see `verify` - entries are refused once the
      // feed has been unreachable for longer than `maxFeedStalenessMs`
      // (two poll intervals by default), because
      // a cache we cannot invalidate is worse than no cache.
      stats.feedPollErrors++;
      lastPollError = { at: Date.now(), message: String(e.message ?? e) };
    }
  }

  if (cache) {
    if (!cache.feedToken) {
      throw new Error("cache requires feedToken (the issuer's BROAUTH_REVOCATION_FEED_TOKEN)");
    }
    cache.pollIntervalMs ??= 5000;
    cache.maxEntries ??= 10_000;
    // Aligned with BroAuth's access-token lifetime (3600s). Since migration
    // 0023 every path that revokes a session emits a feed event - logout,
    // account disable, credential revocation, recovery, account deletion, and
    // refresh supersession - so this is no longer what bounds revocation. It
    // is a backstop against a future path that revokes without emitting, and
    // it is largely subsumed by the `exp` check below, which already stops an
    // entry outliving its token. Lowering it buys a tighter backstop and
    // costs T/maxAgeMs introspections per second: at 100,000 live tokens,
    // 3600s costs 27.8/s and 60s costs 1,667/s, which is what not caching
    // costs. `Infinity` is accepted and means "rely on the feed and `exp`
    // alone".
    cache.maxAgeMs ??= 3_600_000;
    // How long the cache may outlive its last SUCCESSFUL feed poll. This is
    // the resource server's availability envelope: with the issuer down, it
    // keeps serving cached traffic for this long and then stops. Two poll
    // intervals by default - one missed poll is a blip, two is an outage.
    cache.maxFeedStalenessMs ??= cache.pollIntervalMs * 2;
    pollTimer = setInterval(() => void pollFeed(), cache.pollIntervalMs);
    pollTimer.unref?.();
    void pollFeed();
  }

  /** Stops the feed poller. Call it when shutting the server down. */
  createVerifier.stop = () => pollTimer && clearInterval(pollTimer);

  const verifyFn = async function verify({ method, url, authorization, dpop }) {
    stats.verified++;
    // --- 1. the access token -------------------------------------------
    const m = /^DPoP\s+(\S+)$/i.exec(authorization ?? "");
    if (!m) throw new DpopError("missing or malformed Authorization: DPoP header");
    const accessToken = m[1];
    if (!dpop) throw new DpopError("missing DPoP proof header");

    // --- 2. proof shape -------------------------------------------------
    const parts = dpop.split(".");
    if (parts.length !== 3) throw new DpopError("DPoP proof is not a compact JWS");
    let header, claims;
    try {
      header = JSON.parse(b64uToBytes(parts[0]).toString("utf8"));
      claims = JSON.parse(b64uToBytes(parts[1]).toString("utf8"));
    } catch {
      throw new DpopError("DPoP proof header or payload is not JSON");
    }
    if (header.typ !== "dpop+jwt") throw new DpopError(`unexpected typ ${header.typ}`);
    // Both spellings are in the wild for Ed25519 JWS: "EdDSA" (RFC 8037) and
    // the newer "Ed25519". openid-client emits the latter, BroAuth accepts
    // both, and a verifier that takes only one of them rejects real clients.
    if (header.alg !== "EdDSA" && header.alg !== "Ed25519") {
      throw new DpopError(`unexpected alg ${header.alg}`);
    }
    for (const forbidden of ["jku", "x5u", "x5c", "crit"]) {
      if (forbidden in header) throw new DpopError(`header must not carry ${forbidden}`);
    }
    const jwk = header.jwk;
    if (!jwk || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string") {
      throw new DpopError("DPoP proof must embed a public Ed25519 OKP jwk");
    }
    // A private key member in the header means the client leaked its own key;
    // refuse rather than quietly proceed.
    if ("d" in jwk) throw new DpopError("jwk must not contain private key material");

    // --- 3. signature ----------------------------------------------------
    const key = await webcrypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: jwk.x },
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const signed = Buffer.from(`${parts[0]}.${parts[1]}`, "utf8");
    const ok = await webcrypto.subtle.verify(
      { name: "Ed25519" },
      key,
      b64uToBytes(parts[2]),
      signed,
    );
    if (!ok) throw new DpopError("DPoP proof signature does not verify");

    // --- 4/5. htm and htu -------------------------------------------------
    if (claims.htm !== method) {
      throw new DpopError(`htm ${claims.htm} does not match ${method}`);
    }
    const expected = new URL(url);
    const htu = `${expected.origin}${expected.pathname}`;
    if (claims.htu !== htu) throw new DpopError(`htu ${claims.htu} does not match ${htu}`);

    // --- 6. freshness ------------------------------------------------------
    const now = Math.floor(Date.now() / 1000);
    if (typeof claims.iat !== "number") throw new DpopError("iat missing");
    if (claims.iat > now + 5) throw new DpopError("iat is in the future");
    if (now - claims.iat > maxAgeSeconds) throw new DpopError("DPoP proof is stale");

    // --- 7. replay ---------------------------------------------------------
    if (typeof claims.jti !== "string" || !claims.jti) throw new DpopError("jti missing");
    if (!rememberJti(claims.jti, now)) throw new DpopError("DPoP proof replayed");

    // --- 8. ath binds the proof to THIS token -------------------------------
    const expectedAth = bytesToB64u(await sha256(Buffer.from(accessToken, "utf8")));
    if (claims.ath !== expectedAth) {
      throw new DpopError("ath does not match the presented access token");
    }

    // --- 9. introspect, and confirm the token is bound to THIS key ----------
    const jktNow = await jwkThumbprint(jwk);
    if (cache) {
      // Refuse to serve from a cache we can no longer invalidate. Measured
      // from the last SUCCESSFUL poll - see `lastGoodPollAt`.
      const feedIsStale = Date.now() - lastGoodPollAt > cache.maxFeedStalenessMs;
      const hit = entries.get(accessToken);
      const tooOld = hit && Date.now() - hit.cachedAt > cache.maxAgeMs;
      if (hit && !feedIsStale && !tooOld) {
        if (hit.exp && hit.exp <= Math.floor(Date.now() / 1000)) {
          entries.delete(accessToken);
        } else {
          if (hit.jkt !== jktNow) {
            throw new DpopError("token is bound to a different key than signed this proof");
          }
          stats.cacheHits++;
          return { sub: hit.sub, jkt: hit.jkt, expiresAt: hit.exp, cached: true };
        }
      }
    }

    let pending = inflight.get(accessToken);
    if (!pending) {
      stats.introspections++;
      pending = (async () => {
        let res;
        try {
          res = await fetchImpl(`${issuer}/v1/oidc/introspect`, {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({ token: accessToken, token_type_hint: "access_token" }),
          });
        } catch (e) {
          // A refused connection is an ISSUER OUTAGE, not a broken request
          // and not an authentication failure. Without this it escapes as a
          // plain TypeError and the resource server answers 500 - measured.
          // 500 tells a caller "I am broken"; 401 would be worse still,
          // sending it to re-authenticate against an issuer that is down and
          // turning one outage into a login stampede on recovery. 503 is the
          // honest answer: my dependency is unavailable, retry.
          throw new DpopError(`introspection unreachable: ${e.message ?? e}`, 503);
        }
        if (!res.ok) throw new DpopError(`introspection failed: HTTP ${res.status}`, 503);
        return res.json();
      })().finally(() => inflight.delete(accessToken));
      inflight.set(accessToken, pending);
    } else {
      stats.introspectionsCoalesced++;
    }
    const info = await pending;
    if (!info.active) throw new DpopError("access token is not active");

    const jkt = jktNow;
    if (info.cnf?.jkt !== jkt) {
      throw new DpopError("token is bound to a different key than signed this proof");
    }

    if (cache) {
      // Crude bound: a resource server should not be grown without limit by
      // an attacker presenting many distinct valid tokens.
      if (entries.size >= cache.maxEntries) entries.clear();
      entries.set(accessToken, { sub: info.sub, jkt, exp: info.exp, cachedAt: Date.now() });
    }
    return { sub: info.sub, jkt, expiresAt: info.exp, cached: false };
  };

  /** Live counters. `cacheHitRatio` is what determines issuer load. */
  verifyFn.stats = () => ({
    ...stats,
    cacheSize: entries.size,
    cacheHitRatio: stats.verified ? +(stats.cacheHits / stats.verified).toFixed(6) : 0,
    feedCursor: revokedSince,
  });
  return verifyFn;
}
