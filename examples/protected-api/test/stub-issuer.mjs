// A controllable stand-in for BroAuth, so the verifier's behaviour can be
// tested without Docker, without a database, and without real timing.
//
// It answers the only two endpoints a verifier calls - `/v1/oidc/introspect`
// and `/v1/oidc/revocations` - counts every request, and lets a test make
// either of them fail on demand. That is what turns "the feed went away" from
// a manual drill into an assertion.
import http from "node:http";
import { webcrypto } from "node:crypto";

export const b64u = (b) => Buffer.from(b).toString("base64url");

/** A DPoP keypair plus everything needed to mint proofs for it. */
export async function makeKey() {
  const kp = await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const jwkFull = await webcrypto.subtle.exportKey("jwk", kp.publicKey);
  const jwk = { crv: "Ed25519", kty: "OKP", x: jwkFull.x };
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  const jkt = b64u(
    new Uint8Array(await webcrypto.subtle.digest("SHA-256", Buffer.from(canonical, "utf8"))),
  );
  return { privateKey: kp.privateKey, jwk, jkt };
}

/** Mints a real DPoP proof. `over` lets a test corrupt exactly one field. */
export async function mintProof(key, { htm = "GET", htu, token, over = {}, header = {} } = {}) {
  const ath = b64u(
    new Uint8Array(await webcrypto.subtle.digest("SHA-256", Buffer.from(token, "utf8"))),
  );
  const h = { typ: "dpop+jwt", alg: "Ed25519", jwk: key.jwk, ...header };
  const claims = {
    htm,
    htu,
    iat: Math.floor(Date.now() / 1000),
    jti: `jti-${Math.random().toString(16).slice(2)}-${Date.now()}`,
    ath,
    ...over,
  };
  const signingInput = `${b64u(Buffer.from(JSON.stringify(h)))}.${b64u(Buffer.from(JSON.stringify(claims)))}`;
  const sig = await webcrypto.subtle.sign(
    { name: "Ed25519" },
    key.privateKey,
    Buffer.from(signingInput, "utf8"),
  );
  return `${signingInput}.${b64u(new Uint8Array(sig))}`;
}

/** The audience every stub token carries unless a test says otherwise. */
export const STUB_AUDIENCE = "https://rs.example";

/** The introspection secret registered for STUB_AUDIENCE. Like the real issuer
 * (RFC 7662 §4), the stub refuses introspection without it, so a verifier that
 * stops sending credentials fails these tests instead of passing them. */
export const STUB_INTROSPECTION_SECRET = "stub-resource-server-secret";

const expectedIntrospectionAuth =
  "Basic " +
  Buffer.from(
    `${new URLSearchParams({ v: STUB_AUDIENCE }).toString().slice(2)}:` +
      `${new URLSearchParams({ v: STUB_INTROSPECTION_SECRET }).toString().slice(2)}`,
  ).toString("base64");

export async function startStubIssuer() {
  const state = {
    // token -> { active, sub, jkt, exp }
    tokens: new Map(),
    introspectCount: 0,
    introspectUnauthorized: 0,
    feedCount: 0,
    feedFails: false,
    introspectFails: false,
    events: [],
    newestAvailable: 0,
    oldestAvailable: null,
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://x");
    const json = (code, body, headers = {}) => {
      res.writeHead(code, { "content-type": "application/json", ...headers });
      res.end(JSON.stringify(body));
    };

    if (url.pathname === "/v1/oidc/introspect") {
      state.introspectCount++;
      if (state.introspectFails) return json(503, { error: "unavailable" });
      if (req.headers.authorization !== expectedIntrospectionAuth) {
        state.introspectUnauthorized++;
        return json(401, { error: "invalid_client" }, {
          "www-authenticate": 'Basic realm="broauth-introspection"',
        });
      }
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const token = new URLSearchParams(Buffer.concat(chunks).toString()).get("token");
      const t = state.tokens.get(token);
      if (!t || !t.active) return json(200, { active: false });
      return json(200, {
        active: true,
        sub: t.sub,
        exp: t.exp,
        token_type: "DPoP",
        cnf: { jkt: t.jkt },
        aud: t.aud ?? STUB_AUDIENCE,
      });
    }

    if (url.pathname === "/v1/oidc/revocations") {
      state.feedCount++;
      if (state.feedFails) return json(503, { error: "feed_unavailable" });
      const since = Number(url.searchParams.get("since") ?? 0);
      const limit = Number(url.searchParams.get("limit") ?? 1000);
      const page = state.events.filter((e) => e.sequence_number > since).slice(0, limit);
      return json(200, {
        events: page,
        next_since: page.length ? page[page.length - 1].sequence_number : since,
        has_more: page.length === limit,
        oldest_available: state.oldestAvailable ?? state.events[0]?.sequence_number ?? null,
        newest_available:
          state.newestAvailable || state.events[state.events.length - 1]?.sequence_number || null,
      });
    }
    json(404, { error: "not_found" });
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  return {
    state,
    issuer: `http://127.0.0.1:${port}`,
    close: () => new Promise((r) => server.close(r)),
    /** Registers a live token bound to `key`. */
    addToken(token, key, sub = "subject-1", exp = Math.floor(Date.now() / 1000) + 3600) {
      state.tokens.set(token, { active: true, sub, jkt: key.jkt, exp });
    },
    revoke(token) {
      const t = state.tokens.get(token);
      if (t) t.active = false;
    },
    pushEvent(subject_id, event_type = "logout") {
      const sequence_number = (state.events[state.events.length - 1]?.sequence_number ?? 0) + 1;
      state.events.push({
        sequence_number,
        event_type,
        subject_id,
        occurred_at: new Date().toISOString(),
      });
      state.newestAvailable = sequence_number;
    },
  };
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
