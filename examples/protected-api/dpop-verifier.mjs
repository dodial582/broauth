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
  //   cache: { feedToken: "...", pollIntervalMs: 5000, maxEntries: 10000 }
  //
  // REVOCATION LAG IS A FUNCTION OF pollIntervalMs. A revoked subject keeps
  // being accepted for at most one poll interval plus the time to serve the
  // poll - so pollIntervalMs: 5000 means "revocation takes effect within
  // ~5 seconds", not "immediately". Choose it deliberately; there is no
  // setting at which caching gives you what the uncached path gives you.
  cache = null,
} = {}) {
  if (!issuer) throw new Error("createVerifier requires an issuer");

  // Bounded so a long-running process cannot be grown without limit by an
  // attacker who simply keeps sending fresh proofs.
  function rememberJti(jti, now) {
    for (const [k, exp] of seenJti) if (exp <= now) seenJti.delete(k);
    if (seenJti.has(jti)) return false;
    seenJti.set(jti, now + maxAgeSeconds);
    return true;
  }

  // ---------------------------------------------------------------------
  // Optional introspection cache, invalidated by the revocation feed.
  // ---------------------------------------------------------------------
  const entries = new Map(); // accessToken -> { sub, jkt, exp, cachedAt }
  let revokedSince = 0;
  let pollTimer = null;
  let lastPollError = null;

  function dropSubject(sub) {
    for (const [token, e] of entries) if (e.sub === sub) entries.delete(token);
  }

  async function pollFeed() {
    try {
      const res = await fetchImpl(
        `${issuer}/v1/oidc/revocations?since=${revokedSince}&limit=1000`,
        { headers: { Authorization: `Bearer ${cache.feedToken}` } },
      );
      if (res.status === 409) {
        // The feed moved backwards: restored from a backup older than our
        // cursor. Everything we hold may be stale in the unsafe direction.
        entries.clear();
        revokedSince = 0;
        lastPollError = null;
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
      for (const e of body.events) dropSubject(e.subject_id);
      revokedSince = body.next_since;
      lastPollError = null;
      // A full page means there is more waiting; drain it now rather than
      // sitting on stale entries until the next tick.
      if (body.has_more) await pollFeed();
    } catch (e) {
      // Record and keep the cache: a feed outage must not take the resource
      // server down with it. But see `verify` - entries are refused once the
      // feed has been unreachable for longer than one poll interval, because
      // a cache we cannot invalidate is worse than no cache.
      lastPollError = { at: Date.now(), message: String(e.message ?? e) };
    }
  }

  if (cache) {
    if (!cache.feedToken) {
      throw new Error("cache requires feedToken (the issuer's BROAUTH_REVOCATION_FEED_TOKEN)");
    }
    cache.pollIntervalMs ??= 5000;
    cache.maxEntries ??= 10_000;
    pollTimer = setInterval(() => void pollFeed(), cache.pollIntervalMs);
    pollTimer.unref?.();
    void pollFeed();
  }

  /** Stops the feed poller. Call it when shutting the server down. */
  createVerifier.stop = () => pollTimer && clearInterval(pollTimer);

  return async function verify({ method, url, authorization, dpop }) {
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
      // Refuse to serve from a cache we can no longer invalidate. One missed
      // poll is tolerable; a feed that has been down longer than an interval
      // means revocations may already have happened that we cannot see.
      const feedIsStale =
        lastPollError && Date.now() - lastPollError.at > cache.pollIntervalMs;
      const hit = entries.get(accessToken);
      if (hit && !feedIsStale) {
        if (hit.exp && hit.exp <= Math.floor(Date.now() / 1000)) {
          entries.delete(accessToken);
        } else {
          if (hit.jkt !== jktNow) {
            throw new DpopError("token is bound to a different key than signed this proof");
          }
          return { sub: hit.sub, jkt: hit.jkt, expiresAt: hit.exp, cached: true };
        }
      }
    }

    const res = await fetchImpl(`${issuer}/v1/oidc/introspect`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: accessToken, token_type_hint: "access_token" }),
    });
    if (!res.ok) throw new DpopError(`introspection failed: HTTP ${res.status}`, 503);
    const info = await res.json();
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
}
