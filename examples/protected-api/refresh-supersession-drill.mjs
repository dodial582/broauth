// Does the revocation feed carry a refresh-superseded session, and does a
// caching resource server act on it WITHOUT relying on a cache age cap?
//
//   node examples/protected-api/refresh-supersession-drill.mjs
//
// Before migration 0023 the refresh grant revoked the old session and wrote
// no revocation_events row, so a caching resource server had nothing to
// invalidate the superseded token: measured returning 200 indefinitely for a
// token the issuer reported active:false. Capping cache entry age bounded
// that, but the cap costs T/A introspections per second and is what forces A
// to be small at scale (docs/ACCESS_TOKEN_FORMAT.md).
//
// This drives the REAL flow - OPAQUE login, authorization_code exchange, then
// a genuine refresh_token grant - rather than simulating the revoke with SQL,
// because the whole point is whether the server's own refresh path emits the
// event. Run the resource server with the cache ON and maxAgeMs DISABLED
// (BROAUTH_CACHE_MAX_AGE_MS=Infinity) so nothing but the feed can invalidate.
import { readFileSync } from "node:fs";
import { randomBytes, createHash } from "node:crypto";

const ISSUER = process.env.BROAUTH_ISSUER ?? "http://localhost:8080";
const API = process.env.API_BASE ?? "http://localhost:4000";
const wasmDir = "/home/mrdf/Projects/broauth/sdk/broauth-client/vendor";

const wasm = await import(`${wasmDir}/broauth_web.js`);
if (wasm.default) {
  try { await wasm.default(readFileSync(`${wasmDir}/broauth_web_bg.wasm`)); } catch {}
}
const { DpopKey, login_start, register_start, generate_device_public_key } = wasm;
const b64u = (b) => Buffer.from(b).toString("base64url");

async function postJson(path, body, headers = {}) {
  const r = await fetch(`${ISSUER}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(`${path} -> ${r.status} ${JSON.stringify(j)}`);
  return j;
}

// --- a client to run the code flow under -----------------------------------
const redirectUri = `http://localhost:9999/cb-${randomBytes(4).toString("hex")}`;
const client = await postJson("/v1/oidc/register", {
  redirect_uris: [redirectUri],
  client_name: "refresh-supersession-drill",
});
const clientId = client.client_id;

// --- a real user, with a key we keep ---------------------------------------
const email = `sup-${randomBytes(4).toString("hex")}@example.com`;
const password = "a perfectly good drill password";
const rs = register_start(password);
const r1 = await postJson("/v1/auth/register/start", { email, opaque_message1: rs.message1 });
const rf = rs.finish(password, r1.opaque_message2);
await postJson("/v1/auth/register/finish", {
  registration_id: r1.registration_id,
  opaque_message3: rf.message3,
  device_pk: generate_device_public_key(),
  claims: { role: "user" },
});
const ls = login_start(password);
const s1 = await postJson("/v1/auth/login/start", { email, opaque_message1: ls.message1 });
const lf = ls.finish(password, s1.opaque_message2);
const loginKey = DpopKey.fromSeed(b64u(randomBytes(32)));
const { session_id: loginSession } = await postJson(
  "/v1/auth/login/finish",
  { login_id: s1.login_id, opaque_message3: lf.message3 },
  { DPoP: loginKey.create_proof("POST", `${ISSUER}/v1/auth/login/finish`) },
);

// --- authorization_code, exactly as the SDK drives it ----------------------
const verifier = b64u(randomBytes(32));
const challenge = b64u(createHash("sha256").update(verifier).digest());
const state = b64u(randomBytes(16));
const query =
  `response_type=code&client_id=${encodeURIComponent(clientId)}` +
  `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid` +
  `&state=${state}&nonce=${b64u(randomBytes(16))}` +
  `&code_challenge=${challenge}&code_challenge_method=S256` +
  // RFC 8707: a token for THIS API, so the resource server's aud check passes.
  `&resource=${encodeURIComponent(API)}`;

const complete = await fetch(`${ISSUER}/v1/oidc/authorize/complete?${query}`, {
  method: "POST",
  redirect: "manual",
  headers: {
    Authorization: `DPoP ${loginSession}`,
    DPoP: loginKey.create_proof_with_ath("POST", `${ISSUER}/v1/oidc/authorize/complete`, loginSession),
  },
});
const cookie = complete.headers.get("set-cookie")?.split(";")[0];
if (!cookie) throw new Error(`authorize/complete gave no cookie (HTTP ${complete.status})`);

const redirected = await fetch(`${ISSUER}/v1/oidc/authorize?${query}`, {
  redirect: "manual",
  headers: { Cookie: cookie },
});
const code = new URL(redirected.headers.get("location")).searchParams.get("code");
if (!code) throw new Error("no authorization code");

// A dedicated key for the token: sessions carries a unique index on dpop_jkt
// among live rows, so the OIDC access token cannot share the login's key.
const tokenKey = DpopKey.fromSeed(b64u(randomBytes(32)));
const exchange = await fetch(`${ISSUER}/v1/oidc/token`, {
  method: "POST",
  headers: {
    "content-type": "application/x-www-form-urlencoded",
    DPoP: tokenKey.create_proof("POST", `${ISSUER}/v1/oidc/token`),
  },
  body: new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    client_id: clientId,
    code_verifier: verifier,
  }),
});
const tokens = await exchange.json();
if (!exchange.ok) throw new Error(`token exchange: ${JSON.stringify(tokens)}`);
const oldToken = tokens.access_token;

const callApi = async (token) => {
  const r = await fetch(`${API}/notes`, {
    headers: {
      Authorization: `DPoP ${token}`,
      DPoP: tokenKey.create_proof_with_ath("GET", `${API}/notes`, token),
    },
  });
  await r.text();
  return r.status;
};

// Warm the resource server's cache with the token that is about to be
// superseded. Three calls so it is certainly a cache hit, not a first sight.
for (let i = 0; i < 3; i++) {
  const st = await callApi(oldToken);
  if (st !== 200) throw new Error(`pre-refresh call returned ${st}, expected 200`);
}
console.log("before refresh:                 HTTP 200 (cached)");

// --- the real refresh: this is what calls revoke_and_create ----------------
const t0 = performance.now();
const refreshed = await fetch(`${ISSUER}/v1/oidc/token`, {
  method: "POST",
  headers: {
    "content-type": "application/x-www-form-urlencoded",
    DPoP: tokenKey.create_proof("POST", `${ISSUER}/v1/oidc/token`),
  },
  body: new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: tokens.refresh_token,
    client_id: clientId,
  }),
});
const newTokens = await refreshed.json();
if (!refreshed.ok) throw new Error(`refresh: ${JSON.stringify(newTokens)}`);
const refreshDone = performance.now();

// RFC 7662 §4: introspection only answers an authenticated resource server,
// and only about tokens issued for it - here, API.
const formEncode = (v) => new URLSearchParams({ v }).toString().slice(2);
const introspectionSecret = process.env.BROAUTH_INTROSPECTION_SECRET;
if (!introspectionSecret) throw new Error("set BROAUTH_INTROSPECTION_SECRET (registered for API)");
const introspected = await fetch(`${ISSUER}/v1/oidc/introspect`, {
  method: "POST",
  headers: {
    "content-type": "application/x-www-form-urlencoded",
    authorization:
      "Basic " +
      Buffer.from(`${formEncode(API)}:${formEncode(introspectionSecret)}`).toString("base64"),
  },
  body: new URLSearchParams({ token: oldToken }),
}).then((r) => r.json());
console.log("issuer says old token active:  ", introspected.active);

// --- how long until the resource server refuses the superseded token? -----
let rejectedAt = null;
let accepted = 0;
const deadline = t0 + 120_000;
while (performance.now() < deadline) {
  const st = await callApi(oldToken);
  if (st !== 200) { rejectedAt = performance.now(); break; }
  accepted++;
  await new Promise((r) => setTimeout(r, 25));
}

if (rejectedAt === null) {
  console.log("STILL ACCEPTED after 120s - the feed did not carry the supersession");
  process.exit(1);
}
console.log(JSON.stringify({
  refresh_call_ms: +(refreshDone - t0).toFixed(1),
  observed_lag_ms: +(rejectedAt - t0).toFixed(1),
  lag_after_refresh_returned_ms: +(rejectedAt - refreshDone).toFixed(1),
  requests_accepted_after_supersession: accepted,
  new_token_still_works: await callApi(newTokens.access_token),
}, null, 2));
