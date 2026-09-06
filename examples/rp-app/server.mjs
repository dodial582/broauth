// A minimal, real relying party for BroAuth.
//
//   cd examples/rp-app && npm install && node server.mjs
//   open http://localhost:3000
//
// This is deliberately built on `openid-client` v6 — a widely used,
// independently maintained OIDC library — rather than hand-rolled HTTP. If a
// standard library cannot drive BroAuth, that is a BroAuth problem, and this
// file is where it shows up.
//
// It performs the whole flow: discovery, dynamic client registration, PKCE,
// authorize, callback, token exchange, ID-token validation against JWKS,
// userinfo, and logout. The library does the validation; this file only
// displays what it accepted.
import * as client from "openid-client";
import { createServer } from "node:http";
import { readFile, writeFile } from "node:fs/promises";

const ISSUER = new URL(process.env.BROAUTH_ISSUER ?? "http://localhost:8080");
const PORT = Number(process.env.PORT ?? 3000);
const BASE = `http://localhost:${PORT}`;
// Override with RP_CALLBACK_PATH if this path was already claimed by another
// client on your BroAuth instance (see the uniqueness note below).
const CALLBACK_PATH = process.env.RP_CALLBACK_PATH ?? "/callback";
const REDIRECT_URI = `${BASE}${CALLBACK_PATH}`;

// --- BroAuth interop notes, all load-bearing -------------------------------
//
// 1. `allowInsecureRequests` is only for the http://localhost dev issuer. A
//    real deployment is HTTPS and this must be removed.
// 2. BroAuth REQUIRES DPoP on the token endpoint and issues
//    `token_type: "DPoP"`, not Bearer. openid-client supports this natively
//    via a DPoP handle; a library or RP that hard-codes Bearer will not work.
// 3. ID tokens are signed EdDSA (Ed25519) by the FROST quorum. A client that
//    assumes RS256 will reject them. openid-client handles EdDSA.
const execute = ISSUER.protocol === "http:" ? [client.allowInsecureRequests] : [];

// Register ONCE and persist, which is what a real RP does anyway.
//
// BroAuth enforces GLOBAL uniqueness of redirect_uris across clients — see
// migrations/0010: with open Dynamic Client Registration, two clients sharing
// a redirect_uri lets a malicious registration intercept a legitimate client's
// authorization codes. It is a deliberate control, and stricter than RFC 7591
// requires. The practical consequence: re-registering the same redirect_uri
// fails with `invalid_redirect_uri`, so an RP that registers on every boot
// works exactly once. Persisting the registration is both the fix and the
// pattern you want in production.
const CLIENT_FILE = new URL("./client.json", import.meta.url);
console.log(`[rp] discovering ${ISSUER}`);
let registered;
try {
  const saved = JSON.parse(await readFile(CLIENT_FILE, "utf8"));
  registered = await client.discovery(
    ISSUER,
    saved.client_id,
    saved.client_metadata,
    undefined,
    { execute },
  );
  console.log(`[rp] reusing saved client_id from client.json`);
} catch {
  try {
    registered = await client.dynamicClientRegistration(
      ISSUER,
      { redirect_uris: [REDIRECT_URI], client_name: "broauth-example-rp" },
      undefined,
      { execute },
    );
  } catch (e) {
    // Turn the library's generic ResponseBodyError into the actionable
    // message the developer actually needs.
    const detail = e?.cause?.error ?? e?.error ?? "";
    if (String(detail).includes("invalid_redirect_uri")) {
      console.error(
        `\n[rp] ${REDIRECT_URI} is already registered to a DIFFERENT client on ` +
          `${ISSUER}.\n` +
          `      BroAuth enforces global uniqueness of redirect_uris across clients\n` +
          `      (a deliberate control against code interception via open DCR).\n\n` +
          `      Fix: keep the client.json this app writes, or pick a free path:\n` +
          `        RP_CALLBACK_PATH=/callback-dev node server.mjs\n`,
      );
      process.exit(1);
    }
    throw e;
  }
  await writeFile(
    CLIENT_FILE,
    JSON.stringify(
      {
        client_id: registered.clientMetadata().client_id,
        client_metadata: registered.clientMetadata(),
      },
      null,
      2,
    ),
  );
  console.log(`[rp] registered a new client and saved client.json`);
}
const meta = registered.serverMetadata();
const clientId = registered.clientMetadata().client_id;
console.log(`[rp] issuer            : ${meta.issuer}`);
console.log(`[rp] client_id         : ${clientId}`);
console.log(`[rp] pkce methods      : ${meta.code_challenge_methods_supported}`);
console.log(`[rp] dpop algs         : ${meta.dpop_signing_alg_values_supported}`);
console.log(`[rp] id_token algs     : ${meta.id_token_signing_alg_values_supported}`);

// One in-memory login attempt + session. A real RP uses a session store.
const pending = new Map();
let session = null;

const page = (body) =>
  `<!doctype html><meta charset=utf-8><title>BroAuth example RP</title>` +
  `<style>body{font:15px system-ui;max-width:44rem;margin:3rem auto;padding:0 1rem}` +
  `pre{background:#f4f4f5;padding:1rem;overflow:auto;border-radius:6px}` +
  `a{color:#2563eb}</style>${body}`;

const server = createServer(async (req, res) => {
  const url = new URL(req.url, BASE);
  const send = (code, html) =>
    res.writeHead(code, { "content-type": "text/html" }).end(page(html));

  try {
    if (url.pathname === "/") {
      return send(
        200,
        session
          ? `<h1>Signed in</h1><p>as <b>${session.claims.sub}</b></p>
             <pre>${JSON.stringify(session, null, 2)}</pre>
             <p><a href="/logout">Log out</a></p>`
          : `<h1>BroAuth example RP</h1>
             <p>A real relying party using <code>openid-client</code>.</p>
             <p><a href="/login">Sign in with BroAuth</a></p>`,
      );
    }

    if (url.pathname === "/login") {
      const codeVerifier = client.randomPKCECodeVerifier();
      const state = client.randomState();
      const nonce = client.randomNonce();
      pending.set(state, { codeVerifier, nonce });
      const authUrl = client.buildAuthorizationUrl(registered, {
        redirect_uri: REDIRECT_URI,
        scope: "openid",
        code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
        code_challenge_method: "S256",
        state,
        nonce,
      });
      return res.writeHead(302, { location: authUrl.href }).end();
    }

    if (url.pathname === CALLBACK_PATH) {
      const state = url.searchParams.get("state");
      const checks = pending.get(state);
      if (!checks) return send(400, "<h1>Unknown or replayed state</h1>");
      pending.delete(state);

      // DPoP is mandatory here. The library binds the key for us.
      const dpopKeys = await client.randomDPoPKeyPair("EdDSA");
      const dpop = client.getDPoPHandle(registered, dpopKeys);

      const tokens = await client.authorizationCodeGrant(
        registered,
        new URL(url.href, BASE),
        {
          pkceCodeVerifier: checks.codeVerifier,
          expectedState: state,
          expectedNonce: checks.nonce,
        },
        undefined,
        { DPoP: dpop },
      );
      // openid-client validated the ID token signature against JWKS plus
      // iss / aud / exp / nonce during the grant above.
      const claims = tokens.claims();
      const userinfo = await client.fetchUserInfo(
        registered,
        tokens.access_token,
        claims.sub,
        { DPoP: dpop },
      );
      session = {
        token_type: tokens.token_type,
        id_token_validated_by_library: true,
        claims,
        userinfo,
      };
      console.log(`[rp] signed in sub=${claims.sub} token_type=${tokens.token_type}`);
      return res.writeHead(302, { location: "/" }).end();
    }

    if (url.pathname === "/logout") {
      session = null;
      return res.writeHead(302, { location: "/" }).end();
    }

    return send(404, "<h1>404</h1>");
  } catch (e) {
    console.error("[rp] error:", e?.message ?? e, e?.cause?.message ?? "");
    return send(500, `<h1>Error</h1><pre>${String(e?.message ?? e)}</pre>`);
  }
});

server.listen(PORT, () => console.log(`[rp] listening on ${BASE}`));
