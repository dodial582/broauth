// Out-of-the-box E2E through the RP app (:3000) against BroAuth (:8080).
//   node examples/rp-app/e2e-smoke.mjs   (with the stack, rp-app and protected-api up)
// No browser: drives the RP's own /login -> authorize -> callback -> /call-api,
// performing the OPAQUE login raw (the browser part) with the RP's own state.
import init, { DpopKey, login_start, register_start, generate_device_public_key }
  from "../../sdk/broauth-client/vendor/broauth_web.js";
import { readFile } from "node:fs/promises";
import { randomBytes } from "node:crypto";
await init({ module_or_path: await readFile(new URL("../../sdk/broauth-client/vendor/broauth_web_bg.wasm", import.meta.url)) });
// Endpoints are env-overridable so this driver can run against a local stack
// (defaults) or a deployed one (e.g. a Kubernetes coordinator reached on a
// forwarded port): BROAUTH_ISSUER must match the coordinator's own ISSUER_URL
// (DPoP htu is checked against it), and RP_URL is where the rp-app listens.
const RP = process.env.RP_URL ?? "http://localhost:3000";
const I = process.env.BROAUTH_ISSUER ?? "http://localhost:8080";
const fail = m => { console.error("E2E FAIL:", m); process.exit(1); };
const email = `rp-e2e-${randomBytes(4).toString("hex")}@broauth.local`, pw = "correct horse battery staple";
const jj = async (p, body, h={}) => (await fetch(I+p,{method:"POST",headers:{"content-type":"application/json",...h},body:JSON.stringify(body)})).json();

// reset the RP's global session, then confirm the logged-out home page
await fetch(`${RP}/logout`, { redirect: "manual" });
let home = await (await fetch(`${RP}/`)).text();
home.includes("Sign in with BroAuth") || fail("logged-out home missing the sign-in link");
console.log("1. GET /            logged-out home OK");

// 1) RP builds the authorize request (PKCE, state, nonce, resource)
const login = await fetch(`${RP}/login`, { redirect: "manual" });
if (login.status !== 302) fail(`/login expected 302, got ${login.status}`);
const authUrl = new URL(login.headers.get("location"));
["state","code_challenge","code_challenge_method","resource","redirect_uri"].forEach(k =>
  authUrl.searchParams.get(k) || fail(`authorize URL missing ${k}`));
console.log(`2. GET /login       302 -> authorize (state, PKCE S256, resource=${authUrl.searchParams.get("resource")})`);

// 2) OPAQUE register + login on :8080 (the browser half), holding the key
const rs = register_start(pw); const r1 = await jj("/v1/auth/register/start", { email, opaque_message1: rs.message1 });
const rf = rs.finish(pw, r1.opaque_message2);
await jj("/v1/auth/register/finish", { registration_id: r1.registration_id, opaque_message3: rf.message3, device_pk: generate_device_public_key(), claims: {} });
const ls = login_start(pw); const l1 = await jj("/v1/auth/login/start", { email, opaque_message1: ls.message1 });
const lf = ls.finish(pw, l1.opaque_message2);
const key = new DpopKey();
const l2 = await jj("/v1/auth/login/finish", { login_id: l1.login_id, opaque_message3: lf.message3 }, { DPoP: key.create_proof("POST", `${I}/v1/auth/login/finish`) });
const session = l2.session_id; session || fail("no session_id from OPAQUE login");
console.log("3. OPAQUE login     session established (password never sent)");

// 3) establish the browser-session cookie, then follow authorize to the code
const q = authUrl.search;
const comp = await fetch(`${I}/v1/oidc/authorize/complete${q}`, { method: "POST", redirect: "manual",
  headers: { Authorization: `DPoP ${session}`, DPoP: key.create_proof_with_ath("POST", `${I}/v1/oidc/authorize/complete`, session) } });
const cookie = comp.headers.get("set-cookie")?.split(";")[0]; cookie || fail(`authorize/complete set no cookie (${comp.status})`);
const authz = await fetch(`${I}/v1/oidc/authorize${q}`, { redirect: "manual", headers: { Cookie: cookie } });
const cb = new URL(authz.headers.get("location")); cb.searchParams.get("code") || fail(`authorize did not return a code: ${cb.search}`);
console.log("4. GET /authorize   303 -> callback with an authorization code");

// 4) hand the callback to the RP: it does the DPoP code exchange + userinfo
const cbResp = await fetch(`${RP}/callback${cb.search}`, { redirect: "manual" });
if (cbResp.status !== 302) fail(`RP /callback expected 302, got ${cbResp.status}: ${await cbResp.text().catch(()=> "")}`);
console.log("5. GET /callback    302 -> / (RP exchanged the code with DPoP, validated the ID token)");

// 5) logged-in home shows the subject and the API link
home = await (await fetch(`${RP}/`)).text();
home.includes('id="call-api"') || fail("logged-in home missing the call-api link");
console.log("6. GET /            signed in, protected-API link present");

// 6) call the developer's own API through the RP (DPoP-bound token)
const callApi = await fetch(`${RP}/call-api`, { redirect: "manual" });
if (callApi.status !== 302) fail(`/call-api expected 302, got ${callApi.status}`);
home = await (await fetch(`${RP}/`)).text();
const m = home.match(/id="api-result">([\s\S]*?)<\/pre>/); m || fail("no api-result rendered");
const result = JSON.parse(m[1]);
if (result.status !== 200) fail(`protected API returned ${result.status}: ${JSON.stringify(result.body)}`);
console.log(`7. GET /call-api    protected API -> 200, notes=${JSON.stringify(result.body?.notes ?? result.body)}`);

console.log("\nE2E PASS: register -> OPAQUE login -> OIDC authorize+PKCE -> DPoP token -> userinfo -> protected API, no 400/dead-end.");
