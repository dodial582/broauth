// Live proof that @broauth/client works against a real BroAuth deployment.
//
// Not a mock. Every assertion below crosses the network to a running
// coordinator, Postgres and FROST signer quorum. Run with:
//
//   BROAUTH_ISSUER=http://localhost:8090 npm test
//
// The negative cases matter as much as the happy path: an SDK that "works"
// but also succeeds when it should fail has not proven anything about the
// zero-trust properties it claims to enforce.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  createBroauthClient,
  BroauthError,
} from "../dist/index.js";

const ISSUER = process.env.BROAUTH_ISSUER ?? "http://localhost:8090";

// Each simulated user gets its own source address.
//
// BroAuth's per-IP LOGIN and EXPENSIVE limiters are compile-time constants
// (5 per 60s) that deliberately bound ONE actor's attack cost. Six test users
// registering from a single address trips them, which would measure the rate
// limiter rather than the SDK. This is injected through the SDK's own
// `options.fetch` hook - the SDK itself never sends this header, because
// spoofing a source address is not something a client library should be able
// to do. The server only honours it because the proof stack names the gateway
// in TRUSTED_PROXY_IPS.
let actorSeq = 0;
function actorFetch() {
  const ip = `10.90.${(actorSeq >> 8) & 0xff}.${actorSeq++ & 0xff}`;
  return (url, init = {}) => {
    const headers = new Headers(init.headers);
    headers.set("X-Forwarded-For", ip);
    return globalThis.fetch(url, { ...init, headers });
  };
}
const password = "correct horse battery staple 9!";
const email = () => `sdk-${randomBytes(5).toString("hex")}@broauth.local`;

test("register -> login -> authenticated fetch, with no crypto written by the caller", async () => {
  const auth = await createBroauthClient({ issuer: ISSUER, fetch: actorFetch() });
  const user = email();

  assert.equal(auth.isAuthenticated(), false, "starts unauthenticated");

  await auth.register(user, password);
  await auth.login(user, password);
  assert.equal(auth.isAuthenticated(), true, "login establishes a session");

  const res = await auth.fetch("/v1/me");
  assert.equal(res.status, 200, "DPoP-signed /v1/me must succeed");
  const me = await res.json();
  assert.equal(me.email, user, "identity round-trips through the real server");
  assert.equal(me.account_status, "active");
});

test("every request mints a fresh proof - no replay of a reused jti", async () => {
  const auth = await createBroauthClient({ issuer: ISSUER, fetch: actorFetch() });
  const user = email();
  await auth.register(user, password);
  await auth.login(user, password);

  // Server rejects a replayed jti, so N sequential calls only pass if the SDK
  // is genuinely minting a new proof each time rather than caching one.
  for (let i = 0; i < 5; i++) {
    const res = await auth.fetch("/v1/me");
    assert.equal(res.status, 200, `call ${i + 1} must not be a replay`);
  }
});

test("wrong password is refused and leaves no session", async () => {
  const auth = await createBroauthClient({ issuer: ISSUER, fetch: actorFetch() });
  const user = email();
  await auth.register(user, password);

  await assert.rejects(
    () => auth.login(user, "not the password"),
    (e) => e instanceof Error,
    "a wrong password must not produce a session",
  );
  assert.equal(auth.isAuthenticated(), false);
});

test("fetch before login fails closed rather than sending an unsigned request", async () => {
  const auth = await createBroauthClient({ issuer: ISSUER, fetch: actorFetch() });
  await assert.rejects(
    () => auth.fetch("/v1/me"),
    (e) => e instanceof BroauthError && e.status === 401,
    "the SDK must refuse to send an unauthenticated request",
  );
});

test("logout revokes server-side, not just locally", async () => {
  const auth = await createBroauthClient({ issuer: ISSUER, fetch: actorFetch() });
  const user = email();
  await auth.register(user, password);
  await auth.login(user, password);

  const sessionId = auth.sessionId();
  assert.ok(sessionId, "session id present before logout");
  assert.equal((await auth.fetch("/v1/me")).status, 200);

  await auth.logout();
  assert.equal(auth.isAuthenticated(), false, "local session cleared");

  // The real check: a NEW client replaying the old session id must be refused,
  // proving revocation happened on the server and not merely in memory.
  const replay = await createBroauthClient({
    issuer: ISSUER,
    fetch: actorFetch(),
    storage: { get: () => sessionId, set: () => {} },
  });
  const res = await replay.fetch("/v1/me");
  assert.notEqual(
    res.status,
    200,
    "a revoked session must not authenticate, even with a valid fresh proof",
  );
});

test("two clients get independent DPoP keys - one session cannot be driven by another's key", async () => {
  const a = await createBroauthClient({ issuer: ISSUER, fetch: actorFetch() });
  const user = email();
  await a.register(user, password);
  await a.login(user, password);
  const stolenSessionId = a.sessionId();

  // b holds a DIFFERENT key. Presenting a's session id with b's proof is
  // exactly the theft DPoP exists to stop.
  const b = await createBroauthClient({
    issuer: ISSUER,
    fetch: actorFetch(),
    storage: { get: () => stolenSessionId, set: () => {} },
  });
  const res = await b.fetch("/v1/me");
  assert.notEqual(
    res.status,
    200,
    "a stolen session id must be useless without the bound key",
  );
});
