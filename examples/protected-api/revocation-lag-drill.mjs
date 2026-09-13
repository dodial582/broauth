// Measures the ACTUAL observed revocation lag at a resource server, both ways.
//
//   node examples/protected-api/revocation-lag-drill.mjs "uncached (default)"
//
// Run it against a live stack with the protected API on :4000. To measure the
// cached path, start that API with BROAUTH_REVOCATION_FEED_TOKEN (matching the
// issuer's) and BROAUTH_FEED_POLL_MS set.
//
// It is committed because the numbers in docs/ACCESS_TOKEN_FORMAT.md and
// examples/protected-api/README.md are claims about this system's behaviour,
// and a claim you cannot re-run is a claim someone has to take on trust.
//
// Cached mode: the RS caches introspection and polls the revocation feed, so
// a revoked session keeps being accepted until the next poll invalidates it.
// This measures how long that really is, rather than asserting the poll
// interval and hoping.
//
// Uncached mode: the RS introspects every request, so the very next request
// after revocation must fail. This measures that too, because a claim of
// "immediate" is worth exactly as much as its measurement.
import { readFileSync } from "node:fs";

const ISSUER = "http://localhost:8080";
const API = "http://localhost:4000";
const wasmDir = "/home/mrdf/Projects/broauth/sdk/broauth-client/vendor";
const wasm = await import(`${wasmDir}/broauth_web.js`);
if (wasm.default) {
  try { await wasm.default(readFileSync(`${wasmDir}/broauth_web_bg.wasm`)); } catch {}
}
const { DpopKey, login_start, register_start, generate_device_public_key } = wasm;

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

async function newSession() {
  const email = `revlag-${Math.random().toString(16).slice(2, 10)}@example.com`;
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
  const key = new DpopKey();
  const s2 = await postJson(
    "/v1/auth/login/finish",
    { login_id: s1.login_id, opaque_message3: lf.message3 },
    { DPoP: key.create_proof("POST", `${ISSUER}/v1/auth/login/finish`) },
  );
  return { key, token: s2.session_id };
}

async function callApi({ key, token }) {
  const r = await fetch(`${API}/notes`, {
    headers: {
      Authorization: `DPoP ${token}`,
      DPoP: key.create_proof_with_ath("GET", `${API}/notes`, token),
    },
  });
  await r.text();
  return r.status;
}

async function revokeAtIssuer({ key, token }) {
  // BroAuth verifies htu against the request PATH.
  const r = await fetch(`${ISSUER}/v1/token/revoke`, {
    method: "POST",
    headers: {
      Authorization: `DPoP ${token}`,
      DPoP: key.create_proof_with_ath("POST", `${ISSUER}/v1/token/revoke`, token),
    },
  });
  if (r.status !== 204) throw new Error(`revoke -> ${r.status} ${await r.text()}`);
}

async function drill(label) {
  const sess = await newSession();

  // Warm: prove the chain works and, in cached mode, get the entry cached.
  for (let i = 0; i < 3; i++) {
    const s = await callApi(sess);
    if (s !== 200) throw new Error(`${label}: pre-revoke request got ${s}, expected 200`);
  }

  const revokedAt = performance.now();
  await revokeAtIssuer(sess);
  const revokeReturnedAt = performance.now();

  // Poll hard until the resource server refuses.
  let rejectedAt = null;
  let attempts = 0;
  const deadline = revokedAt + 60_000;
  while (performance.now() < deadline) {
    attempts++;
    const s = await callApi(sess);
    if (s !== 200) { rejectedAt = performance.now(); break; }
    await new Promise((r) => setTimeout(r, 25));
  }
  if (rejectedAt === null) throw new Error(`${label}: still accepted after 60s`);

  return {
    mode: label,
    revoke_call_ms: +(revokeReturnedAt - revokedAt).toFixed(1),
    observed_lag_ms: +(rejectedAt - revokedAt).toFixed(1),
    lag_after_revoke_returned_ms: +(rejectedAt - revokeReturnedAt).toFixed(1),
    requests_accepted_after_revocation: attempts - 1,
  };
}

console.log(JSON.stringify(await drill(process.argv[2] ?? "unspecified"), null, 2));
