// BroAuth quickstart: zero to a verified ID token.
//
//   node examples/quickstart.mjs
//
// Registers an OAuth client, creates a user, logs in with the real OPAQUE
// protocol, completes the OIDC Authorization Code + PKCE flow, and verifies
// the resulting ID token's signature against the live JWKS.
//
// No cryptography is written here. The SDK holds the DPoP key inside
// WebAssembly and signs every request; this file only checks the result.
import { createBroauthClient } from "../sdk/broauth-client/dist/index.js";
import { createPublicKey, verify } from "node:crypto";
import { randomBytes } from "node:crypto";

const ISSUER = process.env.BROAUTH_ISSUER ?? "http://localhost:8080";
const step = (n, msg) => console.log(`\n[${n}] ${msg}`);

const email = `dev-${randomBytes(4).toString("hex")}@example.com`;
const password = "correct horse battery staple";
// Unique per run: BroAuth requires a redirect_uri to be globally unique
// across clients, so a hardcoded one works exactly once and then fails with
// `invalid_redirect_uri` on every later run of this script.
const redirectUri = `http://localhost:3000/callback-${randomBytes(4).toString("hex")}`;

step(1, `Registering an OAuth client at ${ISSUER}`);
const reg = await fetch(`${ISSUER}/v1/oidc/register`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    redirect_uris: [redirectUri],
    client_name: "quickstart",
  }),
});
if (!reg.ok) throw new Error(`client registration failed: HTTP ${reg.status}`);
const { client_id } = await reg.json();
console.log(`    client_id = ${client_id}`);

step(2, "Creating a user and logging in (real OPAQUE — the password never leaves this process)");
const auth = await createBroauthClient({ issuer: ISSUER });
await auth.register(email, password);
await auth.login(email, password);
console.log(`    logged in as ${email}`);

step(3, "Calling a protected endpoint (DPoP-signed automatically)");
const me = await auth.fetch("/v1/me");
console.log(`    GET /v1/me -> ${me.status}`, await me.json());

step(4, "Completing the OIDC Authorization Code + PKCE flow");
const tokens = await auth.authorize({ clientId: client_id, redirectUri });
console.log(`    token_type = ${tokens.token_type}`);
console.log(`    id_token   = ${tokens.id_token.slice(0, 48)}...`);

step(5, "Verifying the ID token signature against the live JWKS");
const [h, p, sig] = tokens.id_token.split(".");
const header = JSON.parse(Buffer.from(h, "base64url"));
const claims = JSON.parse(Buffer.from(p, "base64url"));
const jwks = await (await fetch(`${ISSUER}/.well-known/jwks.json`)).json();
const jwk = jwks.keys.find((k) => k.kid === header.kid);
if (!jwk) throw new Error(`no JWKS key matches kid ${header.kid}`);

const ok = verify(
  null,
  Buffer.from(`${h}.${p}`),
  createPublicKey({ key: jwk, format: "jwk" }),
  Buffer.from(sig, "base64url"),
);
if (!ok) throw new Error("ID TOKEN SIGNATURE INVALID");

console.log(`    signature  = VALID (alg ${header.alg}, kid ${header.kid})`);
console.log(`    iss        = ${claims.iss}`);
console.log(`    sub        = ${claims.sub}`);
console.log(`    aud        = ${claims.aud}`);

console.log(`
Done. That ID token was signed by a quorum of independent FROST signers —
no single process, including the coordinator, could have minted it alone.`);
