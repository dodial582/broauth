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
//   BROAUTH_ISSUER default http://localhost:8080
import { createServer } from "node:http";
import { createVerifier, DpopError } from "./dpop-verifier.mjs";

const PORT = Number(process.env.API_PORT ?? 4000);
const BASE = process.env.API_BASE_URL ?? `http://localhost:${PORT}`;
const ISSUER = process.env.BROAUTH_ISSUER ?? "http://localhost:8080";

const verify = createVerifier({ issuer: ISSUER });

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
