// A minimal resource server protected by BroAuth access tokens.
//
// This is the half of the integration a developer has to write themselves.
// The login half is examples/rp-app; this is what sits behind it, holding the
// developer's actual data.
//
//   node examples/protected-api/server.mjs
//   # then: examples/rp-app calls GET /notes with the token it received
//
// Env:
//   API_PORT       default 4000
//   API_BASE_URL   default http://localhost:4000 - the URL clients reach this
//                  service at. Used to check `htu`. Set it explicitly behind a
//                  proxy: deriving it from the Host header would let a caller
//                  choose the value their own proof is checked against.
//   API_AUDIENCE   default API_BASE_URL - this service's identifier: the exact
//                  `resource` clients request tokens for (RFC 8707). A token
//                  whose `aud` differs is refused, so a token issued for some
//                  other API cannot be replayed here.
//   BROAUTH_ISSUER default http://localhost:8080
import { createServer } from "node:http";
import { createVerifier, DpopError } from "./dpop-verifier.mjs";

const PORT = Number(process.env.API_PORT ?? 4000);
const BASE = process.env.API_BASE_URL ?? `http://localhost:${PORT}`;
const ISSUER = process.env.BROAUTH_ISSUER ?? "http://localhost:8080";
const AUDIENCE = process.env.API_AUDIENCE ?? BASE;

// Caching is OFF unless BROAUTH_REVOCATION_FEED_TOKEN is set. The default
// path introspects every request. Caching reduces those calls but observes
// committed invalidations after feed polling, transport and scheduling.
// The interval alone is not a wall-clock guarantee. See
// docs/REVOCATION_COMPLETENESS.md for evidence, outage policy and limits.
const FEED_TOKEN = process.env.BROAUTH_REVOCATION_FEED_TOKEN;
const POLL_MS = Number(process.env.BROAUTH_FEED_POLL_MS ?? 5000);
// Hard cap on cache staleness, including for revocations the feed does not
// carry. Costs issuer load - see the sizing section of the README.
const MAX_AGE_MS = Number(process.env.BROAUTH_CACHE_MAX_AGE_MS ?? 3600000);
// The cascade brake: a hard cap on what this resource server will ever ask of
// BroAuth, and the bounded-stale window it falls back to when that cap binds.
const MAX_INTROSPECT_PER_S = Number(process.env.BROAUTH_MAX_INTROSPECTIONS_PER_S ?? 20);
const STALE_IF_ERROR_MS = Number(process.env.BROAUTH_STALE_IF_ERROR_MS ?? 60000);
// REQUIRED: this API's introspection secret, registered with the issuer in
// its resource-server registry under AUDIENCE (RFC 7662 §4). createVerifier
// refuses to start without it.
const INTROSPECTION_SECRET = process.env.BROAUTH_INTROSPECTION_SECRET;
const verify = createVerifier({
  issuer: ISSUER,
  audience: AUDIENCE,
  introspectionSecret: INTROSPECTION_SECRET,
  ...(FEED_TOKEN
    ? {
        cache: {
          feedToken: FEED_TOKEN,
          pollIntervalMs: POLL_MS,
          maxAgeMs: MAX_AGE_MS,
          maxIntrospectionsPerSecond: MAX_INTROSPECT_PER_S,
          staleIfErrorMs: STALE_IF_ERROR_MS,
        },
      }
    : {}),
});
if (FEED_TOKEN) {
  console.log(
    `[protected-api] introspection cache ON: feed polled every ${POLL_MS}ms, entries ` +
      `capped at ${MAX_AGE_MS}ms; poll interval is not a revocation SLA. Issuer calls ` +
      `capped at ${MAX_INTROSPECT_PER_S}/s; when that binds it serves entries up to ` +
      `${STALE_IF_ERROR_MS}ms stale rather than flooding the issuer`,
  );
} else {
  console.log("[protected-api] introspection cache OFF - issuer checked on every request");
}

// Per-user data, so the response proves the token was resolved to a subject
// rather than merely accepted.
const notes = new Map();

const send = (res, status, body) => {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload),
  });
  res.end(payload);
};

createServer(async (req, res) => {
  const url = new URL(req.url, BASE);

  if (url.pathname === "/health") return send(res, 200, { ok: true });

  // Verifier counters. The cache hit ratio here is what determines how much
  // load this resource server puts on BroAuth - see the sizing section of
  // this directory's README.
  if (url.pathname === "/stats") return send(res, 200, verify.stats?.() ?? { cache: "off" });

  if (url.pathname !== "/notes") return send(res, 404, { error: "not_found" });

  // Test hook: dump one request's credentials so the Python verifier in this
  // directory can be exercised against a REAL token and a REAL proof rather
  // than a synthetic one. Off unless the env var is set.
  if (process.env.CAPTURE_HEADERS_TO) {
    await import("node:fs/promises").then((fs) =>
      fs.writeFile(
        process.env.CAPTURE_HEADERS_TO,
        JSON.stringify(
          {
            method: req.method,
            url: `${BASE}${url.pathname}`,
            authorization: req.headers.authorization,
            dpop: req.headers.dpop,
          },
          null,
          2,
        ),
      ),
    );
  }

  let claims;
  try {
    claims = await verify({
      method: req.method,
      url: `${BASE}${url.pathname}`,
      authorization: req.headers.authorization,
      dpop: req.headers.dpop,
    });
  } catch (e) {
    if (e instanceof DpopError) {
      // Log every rejection. A resource server that refuses silently is
      // undebuggable from the client side, where all you see is 401.
      console.warn(`[protected-api] ${req.method} ${url.pathname} rejected: ${e.message}`);

      // An issuer outage is NOT an authentication failure, and must not be
      // dressed as one. Sending `WWW-Authenticate: ... invalid_token` with a
      // 503 tells a client its token is bad when it is fine, and a
      // well-behaved client reacts by discarding it and re-authenticating -
      // against the issuer that is down. That converts one outage into a
      // login stampede the moment it recovers. Retry-After says the true
      // thing instead: nothing is wrong with you, come back shortly.
      if (e.status === 503) {
        res.setHeader("Retry-After", "5");
        return send(res, 503, {
          error: "temporarily_unavailable",
          error_description: e.message,
        });
      }

      // The issuer refused THIS server's introspection credentials: a
      // misconfiguration here. Like an outage, it must not be dressed as an
      // authentication failure - no WWW-Authenticate, or the client throws
      // away a good token and re-authenticates for nothing.
      if (e.status === 500) {
        return send(res, 500, {
          error: "server_error",
          error_description: "this resource server is misconfigured",
        });
      }

      // RFC 9449 §7.1: tell the client this resource speaks DPoP, so a
      // Bearer-only client fails with a usable message instead of a bare 401.
      res.setHeader("WWW-Authenticate", `DPoP error="invalid_token", error_description="${e.message}"`);
      return send(res, e.status, { error: "invalid_token", error_description: e.message });
    }
    console.error("[protected-api] unexpected", e);
    return send(res, 500, { error: "server_error" });
  }

  const mine = notes.get(claims.sub) ?? [];
  if (req.method === "GET") {
    return send(res, 200, { sub: claims.sub, jkt: claims.jkt, notes: mine });
  }
  if (req.method === "POST") {
    mine.push({ at: new Date().toISOString() });
    notes.set(claims.sub, mine);
    return send(res, 201, { sub: claims.sub, notes: mine });
  }
  return send(res, 405, { error: "method_not_allowed" });
}).listen(PORT, () => {
  console.log(`[protected-api] listening on ${BASE}, trusting issuer ${ISSUER}`);
});
