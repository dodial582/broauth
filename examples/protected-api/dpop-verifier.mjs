// A DPoP-bound access token verifier for a BroAuth-protected resource server.
//
// LIFT THIS FILE. It is dependency-free (Node's built-in webcrypto only) and
// is the whole of what a resource server needs. It is written to be copied
// into your own service, not imported from here.
//
//   import { createVerifier } from "./dpop-verifier.mjs";
//   const verify = createVerifier({
//     issuer: "https://id.example.com",
//     audience: "https://api.example.com",   // THIS server's identifier (RFC 8707)
//     introspectionSecret: process.env.BROAUTH_INTROSPECTION_SECRET, // registered with the issuer
//   });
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
//  10. The token's introspected `aud` equals `audience`, this server's own
//      identifier (RFC 8707 / RFC 9700 §2.3). Clients request a token for one
//      resource server with `resource=` at /authorize; a token minted for any
//      other resource server, or a first-party token (whose aud is the issuer),
//      is refused here. `audience` is required, so this check cannot be left off.
//
// ---------------------------------------------------------------------------
// WHAT THIS DOES NOT CHECK - your job, not this module's
// ---------------------------------------------------------------------------
//   * Scopes, roles, or any authorization beyond "this is a live token held
//     by its rightful owner". `sub` is returned; deciding what `sub` may do
//     is your application's business.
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
/// RFC 7638: SHA-256 over canonical JSON of the REQUIRED members only, in
/// lexicographic order, no whitespace. The member set differs per key type -
/// OKP is {crv,kty,x}, EC is {crv,kty,x,y} - and getting that wrong yields a
/// thumbprint that will never match the issuer's `cnf.jkt`.
async function jwkThumbprint(jwk) {
  const canonical =
    jwk.kty === "EC"
      ? JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })
      : JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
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
  // REQUIRED. This resource server's own identifier - the exact `resource`
  // string clients request tokens for (RFC 8707), usually its base URL. A token
  // whose introspected `aud` differs is refused: without this, a token minted
  // for any other resource server that trusts the same issuer is accepted here.
  audience,
  // REQUIRED. This resource server's introspection secret. The issuer only
  // answers introspection for registered protected resources that
  // authenticate (RFC 7662 §4), sent as client_secret_basic with `audience`
  // as the client id (RFC 6749 §2.3.1). Keep it out of source control.
  introspectionSecret,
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
  // With a healthy feed, committed invalidations are observed on a later
  // poll; P is the scheduling interval, not a hard wall-clock SLA. Transport,
  // event draining, scheduling and clock error must also be bounded by the
  // deployment. maxAgeMs and token expiry independently bound cache reuse.
  // During outages maxFeedStalenessMs and staleIfErrorMs govern acceptance;
  // a universal "revokes within P" promise would be false.
  cache = null,
} = {}) {
  if (!issuer) throw new Error("createVerifier requires an issuer");
  if (typeof audience !== "string" || audience.length === 0) {
    throw new TypeError(
      "createVerifier requires an audience: this resource server's own identifier. " +
        "Without it, tokens issued for any other resource server would be accepted.",
    );
  }
  if (typeof introspectionSecret !== "string" || introspectionSecret.length === 0) {
    throw new TypeError(
      "createVerifier requires an introspectionSecret: the issuer refuses " +
        "introspection from unauthenticated resource servers (RFC 7662 §4).",
    );
  }
  // RFC 6749 §2.3.1: each part form-urlencoded, then base64 of "id:secret".
  const formEncode = (v) => new URLSearchParams({ v }).toString().slice(2);
  const introspectionAuth =
    "Basic " +
    Buffer.from(`${formEncode(audience ?? "")}:${formEncode(introspectionSecret)}`).toString(
      "base64",
    );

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
  const inflight = new Map(); // accessToken -> { promise, generation }
  // A completed feed invalidation fences issuer responses begun earlier.
  // Otherwise an in-flight active response can reinsert a just-revoked token.
  let invalidationGeneration = 0;
  function clearEntries() {
    invalidationGeneration++;
    entries.clear();
  }
  let initialPoll = Promise.resolve();
  let pollInFlight = null;
  // Counters, so an operator can size this rather than guess. The cache hit
  // ratio is the whole economics of the cached mode: it is what turns N
  // protected requests per second into far fewer introspections per second
  // against the issuer.
  const stats = {
    verified: 0,
    introspections: 0,
    introspectionsCoalesced: 0,
    cacheHits: 0,
    staleServed: 0,
    feedPolls: 0,
    feedEvents: 0,
    feedPollErrors: 0,
  };
  let revokedSince = 0;
  // The feed generation our cursor belongs to. The issuer refuses any
  // `since > 0` that does not carry it (409 feed_generation_mismatch): after a
  // database restore the operator rotates the generation, and echoing the old
  // one is how a consumer gets told to rebuild. Learned from every 200, and
  // forgotten on every rebuild, which bootstraps `since=0` without one.
  let feedGeneration = null;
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
  let consecutiveFeedFailures = 0;
  let nextPollNotBefore = 0;
  // Continuously-refilled token bucket over this verifier's own issuer calls.
  //
  // It starts FULL and its capacity is several seconds of the sustained rate,
  // both deliberately. A bucket that starts empty rejects the first requests a
  // freshly started resource server ever sees, on a completely healthy system
  // - caught by `test/verifier.test.mjs` before this shipped. And a capacity
  // equal to the per-second rate cannot absorb the ordinary burst of distinct
  // tokens that arrives after a deploy or a login spike, which are legitimate
  // cache misses, not a stampede. The sustained rate is what protects the
  // issuer; the burst is what stops the cap becoming its own outage.
  let introspectTokens = 0;
  let bucketLastRefill = Date.now();
  function spendIntrospectionToken() {
    const now = Date.now();
    const rate = cache.maxIntrospectionsPerSecond;
    introspectTokens = Math.min(
      cache.introspectionBurst,
      introspectTokens + ((now - bucketLastRefill) / 1000) * rate,
    );
    bucketLastRefill = now;
    if (introspectTokens < 1) return false;
    introspectTokens -= 1;
    return true;
  }

  function dropSubject(sub) {
    for (const [token, e] of entries) if (e.sub === sub) entries.delete(token);
  }

  async function pollFeedPage() {
    if (Date.now() < nextPollNotBefore) return; // backing off, with jitter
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
          clearEntries();
          revokedSince = head.newest_available ?? 0;
          feedGeneration = head.generation ?? null;
          seekedToHead = true;
          lastPollError = null;
          lastGoodPollAt = Date.now();
          consecutiveFeedFailures = 0;
          nextPollNotBefore = 0;
          return;
        }
        // Fall through to the normal path, which handles 404/409/errors.
      }
      // A positive cursor is only meaningful within the generation it was
      // read in, so it always travels with that generation.
      const generationParam =
        revokedSince > 0 && feedGeneration
          ? `&generation=${encodeURIComponent(feedGeneration)}`
          : "";
      const res = await fetchImpl(
        `${issuer}/v1/oidc/revocations?since=${revokedSince}&limit=1000${generationParam}`,
        { headers: { Authorization: `Bearer ${cache.feedToken}` } },
      );
      if (res.status === 409) {
        // The feed moved backwards or was rotated to a new generation:
        // restored from a backup older than our cursor. Everything we hold
        // may be stale in the unsafe direction.
        clearEntries();
        revokedSince = 0;
        feedGeneration = null;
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
      // BIGSERIAL gaps also arise from rollbacks. The issuer's 409 is
      // the rebuild signal; a successful since=0 page must advance even if
      // its first retained sequence is greater than one.
      if (body.events.length) invalidationGeneration++;
      stats.feedEvents += body.events.length;
      for (const e of body.events) dropSubject(e.subject_id);
      revokedSince = body.next_since;
      feedGeneration = body.generation ?? feedGeneration;
      lastPollError = null;
      lastGoodPollAt = Date.now();
      consecutiveFeedFailures = 0;
      nextPollNotBefore = 0;
      // A full page means there is more waiting; drain it now rather than
      // sitting on stale entries until the next tick.
      if (body.has_more) await pollFeedPage();
    } catch (e) {
      // Record and keep the cache: a feed outage must not take the resource
      // server down with it. But see `verify` - entries are refused once the
      // feed has been unreachable for longer than `maxFeedStalenessMs`
      // (two poll intervals by default), because
      // a cache we cannot invalidate is worse than no cache.
      stats.feedPollErrors++;
      lastPollError = { at: Date.now(), message: String(e.message ?? e) };
      // Exponential backoff with full jitter. Without it every resource
      // server retries on the same fixed cadence and they all return together
      // the instant the feed recovers - a synchronised stampede onto a
      // component that has just come back up. Capped at 8 intervals so a
      // recovered feed is still noticed promptly.
      consecutiveFeedFailures++;
      const backoff = Math.min(2 ** consecutiveFeedFailures, 8) * cache.pollIntervalMs;
      nextPollNotBefore = Date.now() + Math.random() * backoff;
    }
  }

  function pollFeed() {
    // One poll chain per verifier, including paginated drains. Overlapping
    // responses must not move the cursor backwards or race a rebuild.
    if (!pollInFlight) {
      pollInFlight = pollFeedPage().finally(() => { pollInFlight = null; });
    }
    return pollInFlight;
  }

  if (cache) {
    if (!cache.feedToken) {
      throw new Error("cache requires feedToken (the issuer's BROAUTH_REVOCATION_FEED_TOKEN)");
    }
    cache.pollIntervalMs ??= 5000;
    cache.maxEntries ??= 10_000;
    // The shipped access-token lifetime is 3600s. This is an independent
    // upper bound on entry reuse, including future missing publications.
    // Infinity still requires token expiry and healthy-feed/outage checks.
    cache.maxAgeMs ??= 3_600_000;
    // How long the cache may outlive its last SUCCESSFUL feed poll. This is
    // the resource server's availability envelope: with the issuer down, it
    // keeps serving cached traffic for this long and then stops. Two poll
    // intervals by default - one missed poll is a blip, two is an outage.
    cache.maxFeedStalenessMs ??= cache.pollIntervalMs * 2;
    // THE CASCADE BRAKE. When the feed dies this verifier stops trusting its
    // cache and introspects instead - correct, and measured to raise its
    // issuer load from 0.4/s to its full request rate. BroAuth's shared
    // service-protection bucket refills at 160/s, so past that the fallback
    // sheds traffic belonging to services that were never affected: measured,
    // one resource server falling back at 200 req/s pushed an untouched
    // bystander from 100% to 96.7% success. This caps what this verifier will
    // ever ask of the issuer. 20/s is ~12% of the shared 160/s, so eight
    // resource servers can be in fallback at once without exceeding it. Size
    // it so `instances x maxIntrospectionsPerSecond` stays under the ceiling.
    cache.maxIntrospectionsPerSecond ??= 20;
    // Burst capacity, in tokens. Five seconds of the sustained rate.
    cache.introspectionBurst ??= cache.maxIntrospectionsPerSecond * 5;
    introspectTokens = cache.introspectionBurst; // start full, never empty
    // RFC 5861 `stale-if-error`, applied to authorization: when the issuer
    // errors, a cached entry MAY satisfy the request, bounded by an explicit
    // upper limit on staleness. Used only when the budget above is exhausted
    // or introspection actually failed - never in preference to a real check.
    //
    // Serving stale is a SECURITY decision and it is made deliberately: the
    // alternative is 503, and 503 during an issuer outage means the deployment
    // is down. Note what bounds the risk - during a total issuer outage nobody
    // can revoke anything either, because the revoke endpoint is down too, so
    // this window cannot miss a revocation *made during it*, only one made
    // just before. During a feed-only outage introspection still works and the
    // budget above is spent on real checks first.
    cache.staleIfErrorMs ??= 60_000;
    pollTimer = setInterval(() => void pollFeed(), cache.pollIntervalMs);
    pollTimer.unref?.();
    initialPoll = pollFeed();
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
    for (const forbidden of ["jku", "x5u", "x5c", "crit"]) {
      if (forbidden in header) throw new DpopError(`header must not carry ${forbidden}`);
    }
    const jwk = header.jwk;
    if (!jwk || typeof jwk.x !== "string") {
      throw new DpopError("DPoP proof must embed a public jwk");
    }
    // A private key member in the header means the client leaked its own key;
    // refuse rather than quietly proceed. RFC 9449 §4.3 item 7.
    if ("d" in jwk) throw new DpopError("jwk must not contain private key material");

    // `alg` is checked TOGETHER with `kty` and `crv`, never alone: an alg that
    // disagrees with its own key type is rejected outright rather than
    // reinterpreted as whichever branch happens to parse. That is the shape
    // of an algorithm-confusion attack.
    //
    // Two families, because BroAuth accepts two and a verifier that accepts
    // fewer than its issuer is a trap:
    //
    //   Ed25519 - "EdDSA" (RFC 8037) and "Ed25519" (RFC 9864, which deprecates
    //   the polymorphic spelling). Real clients emit the latter.
    //
    //   ES256 - openid-client's `randomDPoPKeyPair()` DEFAULTS to it
    //   (`generateKeyPair(alg ?? 'ES256')` in its own source), and it does so
    //   without consulting the issuer's advertised algorithms. A developer who
    //   writes the natural one-liner gets an ES256 key, authenticates against
    //   BroAuth fine - the server accepts ES256 - and would then have been
    //   refused by this file. That is the capability mismatch this verifier
    //   used to have and no longer does.
    let key;
    let verifyParams;
    if ((header.alg === "EdDSA" || header.alg === "Ed25519")
        && jwk.kty === "OKP" && jwk.crv === "Ed25519") {
      key = await webcrypto.subtle.importKey(
        "jwk",
        { kty: "OKP", crv: "Ed25519", x: jwk.x },
        { name: "Ed25519" },
        false,
        ["verify"],
      );
      verifyParams = { name: "Ed25519" };
    } else if (header.alg === "ES256" && jwk.kty === "EC" && jwk.crv === "P-256") {
      if (typeof jwk.y !== "string") {
        throw new DpopError("an EC jwk must carry both x and y");
      }
      key = await webcrypto.subtle.importKey(
        "jwk",
        { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      // JWS ECDSA signatures are raw R||S (RFC 7515 §3.4), 64 bytes for
      // P-256 - which is exactly what WebCrypto's ECDSA verify expects, so no
      // DER conversion here. The Python verifier is not so lucky.
      verifyParams = { name: "ECDSA", hash: "SHA-256" };
    } else {
      throw new DpopError(
        `unsupported alg/key combination: alg=${header.alg} kty=${jwk.kty} crv=${jwk.crv}`,
      );
    }

    // --- 3. signature ----------------------------------------------------
    const signed = Buffer.from(`${parts[0]}.${parts[1]}`, "utf8");
    const ok = await webcrypto.subtle.verify(
      verifyParams,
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
    // Do not populate a cache while its initial head seek can skip the
    // corresponding invalidation. Failed startup polls retain the normal
    // outage behavior; a subsequent successful seek clears and fences it.
    if (cache) await initialPoll;

    // Serving a cached entry, wherever the decision below lands.
    const serveHit = (hit, stale) => {
      // A network attempt can outlive the earlier expiry check or a feed
      // invalidation. A captured fallback reference is not authority.
      if (hit.exp <= Math.floor(Date.now() / 1000) ||
          Date.now() - hit.cachedAt > cache.maxAgeMs ||
          entries.get(accessToken) !== hit) {
        throw new DpopError("cached access token is expired or invalidated");
      }
      if (hit.jkt !== jktNow) {
        throw new DpopError("token is bound to a different key than signed this proof");
      }
      stats.cacheHits++;
      if (stale) stats.staleServed++;
      return { sub: hit.sub, jkt: hit.jkt, expiresAt: hit.exp, cached: true, stale };
    };

    let hit = null;
    if (cache) {
      hit = entries.get(accessToken) ?? null;
      if (hit && hit.exp && hit.exp <= Math.floor(Date.now() / 1000)) {
        entries.delete(accessToken);
        hit = null;
      }
      if (hit && Date.now() - hit.cachedAt > cache.maxAgeMs) hit = null;

      // The normal path: the feed is current, so the cache is invalidatable
      // and an entry is as good as a fresh check.
      const feedIsStale = Date.now() - lastGoodPollAt > cache.maxFeedStalenessMs;
      if (hit && !feedIsStale) return serveHit(hit, false);

      // The feed is stale, so this entry can no longer be invalidated by it.
      // Prefer a real introspection - it is authoritative and, during a
      // feed-only outage, still available. Spend from the bucket to get one.
      // If the budget is gone, THIS is the branch that used to flood the
      // issuer with one call per request and shed everyone else's traffic.
      if (hit && !spendIntrospectionToken()) {
        const staleFor = Date.now() - hit.verifiedAt;
        if (staleFor <= cache.staleIfErrorMs) return serveHit(hit, true);
        throw new DpopError(
          `introspection budget exhausted and cached entry is ${Math.round(staleFor / 1000)}s ` +
            `stale (limit ${Math.round(cache.staleIfErrorMs / 1000)}s)`,
          503,
        );
      }
      // No usable cache entry: the budget still applies, because an
      // unbounded miss rate is the same stampede by another name.
      if (!hit && !spendIntrospectionToken()) {
        throw new DpopError("introspection budget exhausted, no cached entry", 503);
      }
    }

    let pending = inflight.get(accessToken);
    if (!pending) {
      stats.introspections++;
      const generation = invalidationGeneration;
      const promise = (async () => {
        let res;
        try {
          res = await fetchImpl(`${issuer}/v1/oidc/introspect`, {
            method: "POST",
            headers: {
              "content-type": "application/x-www-form-urlencoded",
              authorization: introspectionAuth,
            },
            // `resource` lets the issuer refuse another audience's token itself;
            // `aud` is still checked below, so this never depends on the issuer.
            body: new URLSearchParams({
              token: accessToken,
              token_type_hint: "access_token",
              resource: audience,
            }),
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
        // 401 means the issuer rejected THIS server's credentials: a
        // misconfiguration here, not an outage (503 would invite retries) and
        // not the caller's fault (401 would send them to re-authenticate).
        if (res.status === 401) {
          throw new DpopError("introspection refused this resource server's credentials", 500);
        }
        if (!res.ok) throw new DpopError(`introspection failed: HTTP ${res.status}`, 503);
        return res.json();
      })().finally(() => inflight.delete(accessToken));
      pending = { promise, generation };
      inflight.set(accessToken, pending);
    } else {
      stats.introspectionsCoalesced++;
    }
    let info;
    try {
      info = await pending.promise;
    } catch (e) {
      if (cache && pending.generation !== invalidationGeneration) {
        throw new DpopError("revocation feed changed during introspection; retry", 503);
      }
      // RFC 5861 stale-if-error: the issuer errored, so a bounded-stale
      // cached entry satisfies the request rather than failing it.
      if (cache && hit && e instanceof DpopError && e.status === 503) {
        const staleFor = Date.now() - hit.verifiedAt;
        if (staleFor <= cache.staleIfErrorMs) return serveHit(hit, true);
      }
      throw e;
    }
    if (cache && pending.generation !== invalidationGeneration) {
      throw new DpopError("revocation feed changed during introspection; retry", 503);
    }
    if (!info.active) throw new DpopError("access token is not active");
    if (!Number.isFinite(info.exp) || info.exp <= Math.floor(Date.now() / 1000)) {
      throw new DpopError("access token is expired");
    }
    if (info.aud !== audience) {
      throw new DpopError("access token was issued for a different audience");
    }

    const jkt = jktNow;
    if (info.cnf?.jkt !== jkt) {
      throw new DpopError("token is bound to a different key than signed this proof");
    }

    if (cache) {
      // Crude bound: a resource server should not be grown without limit by
      // an attacker presenting many distinct valid tokens.
      if (entries.size >= cache.maxEntries) entries.clear();
      entries.set(accessToken, {
        sub: info.sub,
        jkt,
        exp: info.exp,
        cachedAt: Date.now(),
        // When this entry was last confirmed against the issuer. `staleFor`
        // is measured from here, not from first insertion.
        verifiedAt: Date.now(),
      });
    }
    return { sub: info.sub, jkt, expiresAt: info.exp, cached: false };
  };

  /** Live counters. `cacheHitRatio` is what determines issuer load. */
  verifyFn.stop = () => pollTimer && clearInterval(pollTimer);
  verifyFn.stats = () => ({
    ...stats,
    cacheSize: entries.size,
    cacheHitRatio: stats.verified ? +(stats.cacheHits / stats.verified).toFixed(6) : 0,
    feedCursor: revokedSince,
  });
  return verifyFn;
}
