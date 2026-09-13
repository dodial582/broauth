// Proves an ES256 client works end to end: BroAuth AND the resource server.
//
//   node examples/protected-api/es256-drill.mjs
//
// This is the trap it exists to keep closed. `openid-client`'s
// `randomDPoPKeyPair()` defaults to ES256 - literally
// `generateKeyPair(alg ?? 'ES256')` in its own source - and it picks that
// default WITHOUT consulting the issuer's `dpop_signing_alg_values_supported`.
// So the natural one-liner gives a developer an ES256 key. BroAuth accepts
// ES256, so login and the token exchange succeed. The reference verifiers in
// this directory were Ed25519-only, so the very next call - to the developer's
// own API, using the file they were told to copy - was refused.
//
// The drill therefore calls `randomDPoPKeyPair()` with NO argument on purpose.
// Passing "ES256" explicitly would test the algorithm; passing nothing tests
// the trap.
import { readFileSync } from "node:fs";
import { randomBytes, createHash, webcrypto } from "node:crypto";

const ISSUER = process.env.BROAUTH_ISSUER ?? "http://localhost:8080";
const API = process.env.API_BASE ?? "http://localhost:4000";
const RP = new URL("../rp-app/node_modules/openid-client/build/index.js", import.meta.url);
const client = await import(RP.pathname);
// http://localhost dev issuer only, exactly as examples/rp-app does.
const execute = new URL(ISSUER).protocol === "http:" ? [client.allowInsecureRequests] : [];

const W = new URL("../../sdk/broauth-client/vendor/", import.meta.url).pathname;
const wasm = await import(`${W}broauth_web.js`);
if (wasm.default) {
  try { await wasm.default(readFileSync(`${W}broauth_web_bg.wasm`)); } catch {}
}
const { DpopKey, login_start, register_start, generate_device_public_key } = wasm;
const b64u = (b) => Buffer.from(b).toString("base64url");

async function pj(path, body, headers = {}) {
  const r = await fetch(`${ISSUER}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(`${path} -> ${r.status} ${JSON.stringify(j)}`);
  return j;
}

// --- a real user -----------------------------------------------------------
const email = `es256-${randomBytes(4).toString("hex")}@example.com`;
const pw = "a perfectly good es256 drill password";
const rs = register_start(pw);
const r1 = await pj("/v1/auth/register/start", { email, opaque_message1: rs.message1 });
const rf = rs.finish(pw, r1.opaque_message2);
await pj("/v1/auth/register/finish", {
  registration_id: r1.registration_id,
  opaque_message3: rf.message3,
  device_pk: generate_device_public_key(),
  claims: { role: "user" },
});
const ls = login_start(pw);
const s1 = await pj("/v1/auth/login/start", { email, opaque_message1: ls.message1 });
const lf = ls.finish(pw, s1.opaque_message2);
const loginKey = DpopKey.fromSeed(b64u(randomBytes(32)));
const { session_id } = await pj(
  "/v1/auth/login/finish",
  { login_id: s1.login_id, opaque_message3: lf.message3 },
  { DPoP: loginKey.create_proof("POST", `${ISSUER}/v1/auth/login/finish`) },
);

// --- the code flow, with openid-client's DEFAULT DPoP key ------------------
const config = await client.discovery(new URL(ISSUER), "placeholder", undefined, undefined, { execute });
const advertised = config.serverMetadata().dpop_signing_alg_values_supported;

const redirectUri = `http://localhost:9999/cb-${randomBytes(4).toString("hex")}`;
const reg = await pj("/v1/oidc/register", {
  redirect_uris: [redirectUri],
  client_name: "es256-drill",
});
const registered = await client.discovery(new URL(ISSUER), reg.client_id, undefined, undefined, { execute });

// NO argument: this is what a developer writes, and it is ES256.
const dpopKeys = await client.randomDPoPKeyPair();
const alg = dpopKeys.privateKey.algorithm.name;
const curve = dpopKeys.privateKey.algorithm.namedCurve ?? "-";
const dpop = client.getDPoPHandle(registered, dpopKeys);

const verifier = client.randomPKCECodeVerifier();
const challenge = await client.calculatePKCECodeChallenge(verifier);
const state = client.randomState();
const nonce = client.randomNonce();
const q =
  `response_type=code&client_id=${encodeURIComponent(reg.client_id)}` +
  `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid&state=${state}` +
  `&nonce=${nonce}&code_challenge=${challenge}&code_challenge_method=S256` +
  // RFC 8707: a token for THIS API. The resource server refuses any other aud.
  `&resource=${encodeURIComponent(API)}`;

const complete = await fetch(`${ISSUER}/v1/oidc/authorize/complete?${q}`, {
  method: "POST",
  redirect: "manual",
  headers: {
    Authorization: `DPoP ${session_id}`,
    DPoP: loginKey.create_proof_with_ath("POST", `${ISSUER}/v1/oidc/authorize/complete`, session_id),
  },
});
const cookie = complete.headers.get("set-cookie")?.split(";")[0];
if (!cookie) throw new Error(`authorize/complete gave no cookie (${complete.status})`);
const redirected = await fetch(`${ISSUER}/v1/oidc/authorize?${q}`, {
  redirect: "manual",
  headers: { Cookie: cookie },
});
const back = new URL(redirected.headers.get("location"));
const code = back.searchParams.get("code");
if (!code) throw new Error(`no code: ${back.searchParams.get("error")}`);

const tokens = await client.authorizationCodeGrant(
  registered,
  new URL(`${redirectUri}?code=${code}&state=${state}`),
  { pkceCodeVerifier: verifier, expectedState: state, expectedNonce: nonce },
  undefined,
  { DPoP: dpop },
);

// --- the call that used to fail: the developer's own API -------------------
const res = await client.fetchProtectedResource(
  registered,
  tokens.access_token,
  new URL(`${API}/notes`),
  "GET",
  undefined,
  undefined,
  { DPoP: dpop },
);
const body = await res.text();

console.log(JSON.stringify({
  issuer_advertises: advertised,
  key_openid_client_chose_by_default: { alg, curve },
  token_exchange: tokens.token_type,
  protected_api_status: res.status,
  protected_api_body: body.slice(0, 120),
  verdict:
    res.status === 200 && curve === "P-256"
      ? "an ES256 client authenticates AND is accepted by the resource server"
      : "FAILED",
}, null, 2));
if (res.status !== 200) process.exit(1);
if (curve !== "P-256") {
  console.error("openid-client did not default to ES256 - this drill is not testing the trap");
  process.exit(1);
}
