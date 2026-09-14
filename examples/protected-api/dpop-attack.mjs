// Live-fire DPoP attack against a running BroAuth stack. Localhost only.
//   node examples/protected-api/dpop-attack.mjs
//
// Does a REAL raw OPAQUE login holding the DPoP key itself (the SDK hides it),
// so it can then forge malformed proofs signed by the session's own key and
// fire them at first-party /v1/me. Every attack line must be REFUSED; the one
// control line must succeed. A single "ACCEPTED (attack)" is a real finding.
import init, { DpopKey, login_start, register_start, generate_device_public_key }
  from "../../sdk/broauth-client/vendor/broauth_web.js";
import { readFile } from "node:fs/promises";
import { randomBytes } from "node:crypto";

await init({ module_or_path: await readFile(new URL("../../sdk/broauth-client/vendor/broauth_web_bg.wasm", import.meta.url)) });
const ISSUER = "http://localhost:8080";
const email = `attack-${randomBytes(4).toString("hex")}@broauth.local`;
const password = "correct horse battery staple";
const j = async (p, body, headers = {}) => {
  const r = await fetch(ISSUER + p, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });
  return { status: r.status, body: await r.json().catch(() => ({})) };
};

// --- real registration + OPAQUE login, keeping the DPoP key ---
const rs = register_start(password);
const r1 = (await j("/v1/auth/register/start", { email, opaque_message1: rs.message1 })).body;
const rf = rs.finish(password, r1.opaque_message2);
await j("/v1/auth/register/finish", { registration_id: r1.registration_id, opaque_message3: rf.message3, device_pk: generate_device_public_key(), claims: {} });
const ls = login_start(password);
const l1 = (await j("/v1/auth/login/start", { email, opaque_message1: ls.message1 })).body;
const lf = ls.finish(password, l1.opaque_message2);
const key = new DpopKey();                                   // WE hold this key
const l2 = (await j("/v1/auth/login/finish", { login_id: l1.login_id, opaque_message3: lf.message3 },
                   { DPoP: key.create_proof("POST", `${ISSUER}/v1/auth/login/finish`) })).body;
const token = l2.session_id;
const ME = `${ISSUER}/v1/me`;
const call = async (label, proof, tok = token, expect = "refuse") => {
  const r = await fetch(ME, { headers: { Authorization: `DPoP ${tok}`, DPoP: proof } });
  const ok = r.status === 200;
  const verdict = expect === "accept"
    ? (ok ? "PASS accepted 200" : `FAIL expected 200 got ${r.status}`)
    : (ok ? "!!! ACCEPTED (attack) !!!" : `PASS refused ${r.status}`);
  console.log(`${verdict}  ${label}`);
};

await call("control (valid proof)", key.create_proof_with_ath("GET", ME, token), token, "accept");
await call("htu points at another host", key.create_proof_with_ath("GET", "http://localhost:9999/v1/me", token));
await call("htu points at another path", key.create_proof_with_ath("GET", `${ISSUER}/v1/admin/users`, token));
await call("htm wrong (POST proof, GET request)", key.create_proof_with_ath("POST", ME, token));
await call("ath bound to another token", key.create_proof_with_ath("GET", ME, "11111111-1111-1111-1111-111111111111"));
const replay = key.create_proof_with_ath("GET", ME, token);
await call("jti replay setup (1st use, legitimate)", replay, token, "accept");
await call("jti replay (2nd use — must refuse)", replay);
const attacker = new DpopKey();                                                              // different key
await call("proof signed by a DIFFERENT key", attacker.create_proof_with_ath("GET", ME, token));
