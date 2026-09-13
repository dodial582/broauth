// `auth.fetch` attaches the session's access token and a DPoP proof. Its own
// contract says it accepts "a path or an absolute URL on the issuer origin".
// These run with no server: the session is seeded through the SDK's `storage`
// option and every outgoing request is recorded through its `fetch` option.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createBroauthClient, BroauthError } from "../dist/index.js";

const ISSUER = "https://id.example.com";
const SESSION = "4f2b3c0e-8a1d-4c6e-9b7f-1d2e3f4a5b6c";

async function client() {
  const sent = [];
  const auth = await createBroauthClient({
    issuer: ISSUER,
    storage: { get: () => SESSION, set: () => {} },
    fetch: async (url, init = {}) => {
      sent.push({ url: String(url), headers: new Headers(init.headers) });
      return new Response("{}", { status: 200 });
    },
  });
  return { auth, sent };
}

for (const foreign of [
  "https://evil.example/steal",
  "https://id.example.com.evil.example/v1/me",
  "http://id.example.com/v1/me",
  "https://id.example.com:8443/v1/me",
]) {
  test(`the session token is never sent to another origin: ${foreign}`, async () => {
    const { auth, sent } = await client();
    await assert.rejects(auth.fetch(foreign), BroauthError);
    assert.equal(sent.length, 0, `a request carrying the session reached ${sent[0]?.url}`);
  });
}

test("a path and a same-origin absolute URL are still signed and sent", async () => {
  const { auth, sent } = await client();
  await auth.fetch("/v1/me");
  await auth.fetch(`${ISSUER}/v1/me`);
  assert.equal(sent.length, 2);
  for (const request of sent) {
    assert.equal(new URL(request.url).origin, ISSUER);
    assert.equal(request.headers.get("authorization"), `DPoP ${SESSION}`);
    assert.ok(request.headers.get("dpop"), "every request carries a proof");
  }
});
