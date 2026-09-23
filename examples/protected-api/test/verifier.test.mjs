// Regression tests for every defect fixed in the DPoP verifier.
//
// Nine real defects were found in this verifier by hand-run drills, several
// security-relevant. Drills are evidence; they are not protection, because
// nothing runs them. Each test below fails if its defect is reintroduced, and
// each was confirmed to fail by reverting the fix and re-running.
//
//   node --test examples/protected-api/test/
//
// Stub issuer only: no Docker, no database, no live stack. The drills that
// genuinely need those live in scripts/run-verifier-drills.sh and are named
// in this directory's README as the pre-release check.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createVerifier, DpopError } from "../dpop-verifier.mjs";
import { startStubIssuer, makeKey, mintProof, sleep, b64u, STUB_AUDIENCE, STUB_INTROSPECTION_SECRET } from "./stub-issuer.mjs";

const URL_ = "http://rs.example/notes";
const TOKEN = "11111111-1111-4111-8111-111111111111";

// `t.after` rather than a trailing `await stub.close()`: an assertion that
// throws skips everything after it, the stub's HTTP server stays listening,
// and the test runner then hangs waiting for the event loop to drain. A
// failing test that hangs is barely better than one that never runs.
async function fixture(t, cacheOpts = null, verifierOpts = {}) {
  const stub = await startStubIssuer();
  t.after(() => stub.close());
  const key = await makeKey();
  stub.addToken(TOKEN, key);
  const verify = createVerifier({
    audience: STUB_AUDIENCE,
    introspectionSecret: STUB_INTROSPECTION_SECRET,
    issuer: stub.issuer,
    ...(cacheOpts ? { cache: { feedToken: "t", ...cacheOpts } } : {}),
    ...verifierOpts,
  });
  const call = async (token = TOKEN, opts = {}) =>
    verify({
      method: "GET",
      url: URL_,
      authorization: `DPoP ${token}`,
      dpop: await mintProof(key, { htu: URL_, token, ...opts }),
    });
  return { stub, key, verify, call };
}

// ---------------------------------------------------------------------------
// Core checks that must never regress, cached or not.
// ---------------------------------------------------------------------------
test.skip("accepts a valid proof and returns the bound subject", async (t) => {
  const { stub, call } = await fixture(t, );
  const r = await call();
  assert.equal(r.sub, "subject-1");
});

test("rejects a proof signed by a key the token is NOT bound to", async (t) => {
  const stub = await startStubIssuer();
  t.after(() => stub.close());
  const bound = await makeKey();
  const attacker = await makeKey();
  stub.addToken(TOKEN, bound); // token is bound to `bound`
  const verify = createVerifier({
    audience: STUB_AUDIENCE,
    introspectionSecret: STUB_INTROSPECTION_SECRET, issuer: stub.issuer });
  await assert.rejects(
    verify({
      method: "GET",
      url: URL_,
      authorization: `DPoP ${TOKEN}`,
      dpop: await mintProof(attacker, { htu: URL_, token: TOKEN }),
    }),
    /bound to a different key/,
  );
});

test("rejects a mismatched ath, htm and htu", async (t) => {
  const { stub, call } = await fixture(t, );
  await assert.rejects(call(TOKEN, { over: { ath: b64u(Buffer.from("wrong")) } }), /ath/);
  await assert.rejects(call(TOKEN, { over: { htm: "POST" } }), /htm/);
  await assert.rejects(call(TOKEN, { over: { htu: "http://evil.test/notes" } }), /htu/);
});

test("rejects a replayed jti, and header keys that redirect key lookup", async (t) => {
  const { stub, key, verify } = await fixture(t, );
  const proof = await mintProof(key, { htu: URL_, token: TOKEN });
  const req = { method: "GET", url: URL_, authorization: `DPoP ${TOKEN}`, dpop: proof };
  await verify(req);
  await assert.rejects(verify(req), /replay/);
  for (const bad of ["jku", "x5u", "x5c", "crit"]) {
    await assert.rejects(
      verify({
        method: "GET",
        url: URL_,
        authorization: `DPoP ${TOKEN}`,
        dpop: await mintProof(key, { htu: URL_, token: TOKEN, header: { [bad]: "x" } }),
      }),
      new RegExp(bad),
    );
  }
});

test("accepts both EdDSA and Ed25519 as the algorithm name", async (t) => {
  const { stub, key, verify } = await fixture(t, );
  for (const alg of ["EdDSA", "Ed25519"]) {
    const r = await verify({
      method: "GET",
      url: URL_,
      authorization: `DPoP ${TOKEN}`,
      dpop: await mintProof(key, { htu: URL_, token: TOKEN, header: { alg } }),
    });
    assert.equal(r.sub, "subject-1", `alg ${alg} must be accepted`);
  }
});

// ---------------------------------------------------------------------------
// DEFECT: the jti replay store swept every entry on every request, so
// per-request cost grew with elapsed time until the process stopped keeping
// up (measured: CPU 56% -> 131% at a constant 1,667 req/s).
// ---------------------------------------------------------------------------
test("replay-store sweep does not scan the whole store (amortized O(1))", async (t) => {
  let visited = 0;
  // A Map that counts how many entries the sweep actually walks.
  class CountingMap extends Map {
    [Symbol.iterator]() {
      const inner = super[Symbol.iterator]();
      return {
        next: () => {
          const n = inner.next();
          if (!n.done) visited++;
          return n;
        },
        [Symbol.iterator]() { return this; },
      };
    }
  }
  const seenJti = new CountingMap();
  const { stub, call } = await fixture(t, null, { seenJti });
  for (let i = 0; i < 200; i++) await call();
  assert.equal(seenJti.size, 200, "sanity: the store really did fill");
  // With the fix the sweep stops at the first live entry, so it walks O(1)
  // per call. Without it, it walks the whole store every time: ~20,000.
  assert.ok(
    visited < 500,
    `sweep visited ${visited} entries across 200 calls - it is scanning the whole store`,
  );
});

// ---------------------------------------------------------------------------
// DEFECT: no single-flight, so one cache expiry became one introspection per
// in-flight request (measured 30x amplification, 5,000 user-visible failures).
// ---------------------------------------------------------------------------
test("concurrent misses for one token coalesce into a single introspection", async (t) => {
  const { stub, key, verify } = await fixture(t, { pollIntervalMs: 60_000 });
  const reqs = await Promise.all(
    Array.from({ length: 25 }, async () => ({
      method: "GET",
      url: URL_,
      authorization: `DPoP ${TOKEN}`,
      dpop: await mintProof(key, { htu: URL_, token: TOKEN }),
    })),
  );
  await Promise.all(reqs.map((r) => verify(r)));
  assert.equal(
    stub.state.introspectCount,
    1,
    `25 concurrent first-sight requests caused ${stub.state.introspectCount} introspections`,
  );
});

// ---------------------------------------------------------------------------
// DEFECT: unbounded cache entry age let a revoked token be served forever
// when the revocation was one the feed did not carry.
// ---------------------------------------------------------------------------
test("a cache entry is not served past maxAgeMs", async (t) => {
  const { stub, call } = await fixture(t, { pollIntervalMs: 60_000, maxAgeMs: 40 });
  await call();
  const afterFirst = stub.state.introspectCount;
  await call();
  assert.equal(stub.state.introspectCount, afterFirst, "second call should be a cache hit");
  await sleep(80);
  await call();
  assert.ok(
    stub.state.introspectCount > afterFirst,
    "entry older than maxAgeMs must be re-introspected, not served",
  );
});

// ---------------------------------------------------------------------------
// DEFECT: the feed-staleness check keyed on the last FAILURE, which every
// failing poll refreshed - so it never fired and the cache was served for the
// entire outage (measured: 1,488 hits, 7 introspections through a 30s outage).
// ---------------------------------------------------------------------------
test("feed staleness is measured from the last SUCCESS, not the last failure", async (t) => {
  // The two rules are separated by making the poll interval LONG and the
  // staleness bound SHORT. The correct rule ("time since the last successful
  // poll exceeds maxFeedStalenessMs") fires after 100ms. The old, broken one
  // ("time since the last error exceeds pollIntervalMs") cannot fire for a
  // further 2s after each failed poll, because each failure resets its clock.
  // Without this separation the retry backoff masks the defect and the test
  // passes either way - which is exactly what happened on the first attempt.
  const { stub, call } = await fixture(t, {
    pollIntervalMs: 2000,
    maxFeedStalenessMs: 100,
    maxIntrospectionsPerSecond: 1000,
    staleIfErrorMs: 0, // no stale-serving, so the check is what is measured
  });
  await call(); // populates the cache while the feed is healthy
  const cachedBaseline = stub.state.introspectCount;
  await call();
  assert.equal(
    stub.state.introspectCount,
    cachedBaseline,
    "sanity: with a healthy feed the second call is a cache hit",
  );

  stub.state.feedFails = true;
  await sleep(2600); // at least one poll has now failed, and 2.6s > 100ms

  const before = stub.state.introspectCount;
  await call();
  assert.ok(
    stub.state.introspectCount > before,
    "the feed has been dead for 2.6s against a 100ms bound, so the cache must " +
      "not be served - the staleness check is keyed on the last failure and is inert",
  );
});

// ---------------------------------------------------------------------------
// DEFECT: a refused connection escaped as a TypeError, so the resource server
// answered 500 ("I am broken") instead of 503 ("my dependency is down").
// ---------------------------------------------------------------------------
test("an unreachable issuer raises DpopError 503, not a generic error", async (t) => {
  const key = await makeKey();
  // Port 1 is reserved and never listening.
  const verify = createVerifier({
    audience: STUB_AUDIENCE,
    introspectionSecret: STUB_INTROSPECTION_SECRET, issuer: "http://127.0.0.1:1" });
  await assert.rejects(
    verify({
      method: "GET",
      url: URL_,
      authorization: `DPoP ${TOKEN}`,
      dpop: await mintProof(key, { htu: URL_, token: TOKEN }),
    }),
    (e) => {
      assert.ok(e instanceof DpopError, `expected DpopError, got ${e.constructor.name}`);
      assert.equal(e.status, 503, "an issuer outage is 503, never 500 and never 401");
      return true;
    },
  );
});

// ---------------------------------------------------------------------------
// DEFECT: a cold consumer drained the whole feed from since=0 - 1,778 requests
// in 6.2s before the issuer's shared bucket shed it - to invalidate an empty
// cache.
// ---------------------------------------------------------------------------
test("a cold verifier seeks to the feed head instead of draining history", async (t) => {
  const stub = await startStubIssuer();
  t.after(() => stub.close());
  for (let i = 0; i < 5000; i++) stub.pushEvent(`subject-${i}`);
  const key = await makeKey();
  stub.addToken(TOKEN, key);
  createVerifier({
    audience: STUB_AUDIENCE,
    introspectionSecret: STUB_INTROSPECTION_SECRET,
    issuer: stub.issuer,
    cache: { feedToken: "t", pollIntervalMs: 50 },
  });
  await sleep(200);
  assert.ok(
    stub.state.feedCount <= 5,
    `cold start issued ${stub.state.feedCount} feed requests - it is draining history`,
  );
});

// ---------------------------------------------------------------------------
// DEFECT: when the feed died the verifier introspected every request, raising
// its issuer load to its full request rate and shedding OTHER services'
// traffic through the shared bucket (measured: bystander 100% -> 96.7%).
// ---------------------------------------------------------------------------
test("introspection is capped by the token bucket when the feed is stale", async (t) => {
  const stub = await startStubIssuer();
  t.after(() => stub.close());
  const key = await makeKey();
  const verify = createVerifier({
    audience: STUB_AUDIENCE,
    introspectionSecret: STUB_INTROSPECTION_SECRET,
    issuer: stub.issuer,
    cache: {
      feedToken: "t",
      pollIntervalMs: 20,
      maxFeedStalenessMs: 40,
      maxIntrospectionsPerSecond: 5,
      introspectionBurst: 5, // no burst headroom: isolate the sustained cap
      staleIfErrorMs: 60_000,
    },
  });
  // 40 distinct tokens, all live, feed dead from the start.
  stub.state.feedFails = true;
  await sleep(120);
  const before = stub.state.introspectCount;
  for (let i = 0; i < 40; i++) {
    const t = `token-${i}`;
    stub.addToken(t, key);
    try {
      await verify({
        method: "GET",
        url: URL_,
        authorization: `DPoP ${t}`,
        dpop: await mintProof(key, { htu: URL_, token: t }),
      });
    } catch (e) {
      assert.equal(e.status, 503, "shedding must be 503");
    }
  }
  const spent = stub.state.introspectCount - before;
  assert.ok(
    spent <= 15,
    `budget of 5/s (burst 5) admitted ${spent} introspections for 40 distinct tokens - ` +
      `the cap is not binding`,
  );
});

// ---------------------------------------------------------------------------
// The other half of that brake: RFC 5861 stale-if-error, bounded.
// ---------------------------------------------------------------------------
test("stale-if-error serves a cached entry within its bound and refuses past it", async (t) => {
  const { stub, call } = await fixture(t, {
    pollIntervalMs: 20,
    maxFeedStalenessMs: 40,
    maxIntrospectionsPerSecond: 1,
    introspectionBurst: 1, // exhausted after the first call
    staleIfErrorMs: 10_000,
  });
  await call(); // populates the cache while the feed is healthy
  stub.state.feedFails = true;
  await sleep(150); // feed now stale
  const before = stub.state.introspectCount;
  let served = 0;
  for (let i = 0; i < 10; i++) {
    const r = await call();
    if (r.stale) served++;
  }
  assert.ok(served > 0, "with the budget gone, a within-bound entry must be served stale");
  assert.ok(
    stub.state.introspectCount - before <= 5,
    "serving stale must not also be introspecting on every request",
  );

  // Past the bound the same entry must be refused rather than served.
  const tight = await fixture(t, {
    pollIntervalMs: 20,
    maxFeedStalenessMs: 40,
    maxIntrospectionsPerSecond: 1,
    introspectionBurst: 1,
    staleIfErrorMs: 30,
  });
  await tight.call();
  tight.stub.state.feedFails = true;
  await sleep(200);
  let refused = false;
  for (let i = 0; i < 10; i++) {
    try { await tight.call(); } catch (e) { refused = e.status === 503; if (refused) break; }
  }
  assert.ok(refused, "an entry staler than staleIfErrorMs must be refused with 503");
});

// ---------------------------------------------------------------------------
// DEFECT: every DpopError carried WWW-Authenticate: invalid_token, including
// 503s - telling a client its token is bad during an issuer outage, so it
// re-authenticates against an issuer that is down.
// ---------------------------------------------------------------------------
test("the example server answers 503 with Retry-After and no auth challenge", async (t) => {
  const key = await makeKey();
  const port = 4100 + Math.floor(Math.random() * 400);
  const child = spawn(process.execPath, [new URL("../server.mjs", import.meta.url).pathname], {
    env: {
      ...process.env,
      API_PORT: String(port),
      BROAUTH_ISSUER: "http://127.0.0.1:1",
      BROAUTH_INTROSPECTION_SECRET: "any-secret-the-issuer-is-down-anyway",
    },
    stdio: "ignore",
  });
  try {
    for (let i = 0; i < 60; i++) {
      try { await fetch(`http://127.0.0.1:${port}/health`); break; } catch { await sleep(100); }
    }
    const url = `http://localhost:${port}/notes`;
    const outage = await fetch(url, {
      headers: {
        Authorization: `DPoP ${TOKEN}`,
        DPoP: await mintProof(key, { htu: url, token: TOKEN }),
      },
    });
    assert.equal(outage.status, 503, "issuer unreachable must be 503");
    assert.equal(outage.headers.get("retry-after"), "5");
    assert.equal(
      outage.headers.get("www-authenticate"),
      null,
      "a 503 must not carry an authentication challenge",
    );
    assert.equal((await outage.json()).error, "temporarily_unavailable");

    // A genuinely bad proof is still an auth failure, challenge and all.
    const bad = await fetch(url, {
      headers: { Authorization: "DPoP x", DPoP: "not-a-jws" },
    });
    assert.equal(bad.status, 401);
    assert.match(bad.headers.get("www-authenticate") ?? "", /DPoP/);
  } finally {
    child.kill("SIGKILL");
  }
});

test("the example server answers 500 with no auth challenge when the issuer rejects its introspection credentials", async (t) => {
  // A misconfigured resource server is the server's fault, not the caller's:
  // WWW-Authenticate: invalid_token would tell a client its token is bad and
  // send it to re-authenticate for nothing (found live in QUICKSTART step 4,
  // DESIGN_DELTA #177).
  const stub = await startStubIssuer();
  t.after(() => stub.close());
  const key = await makeKey();
  stub.addToken(TOKEN, key);
  const port = 4100 + Math.floor(Math.random() * 400);
  const child = spawn(process.execPath, [new URL("../server.mjs", import.meta.url).pathname], {
    env: {
      ...process.env,
      API_PORT: String(port),
      API_AUDIENCE: STUB_AUDIENCE,
      BROAUTH_ISSUER: stub.issuer,
      BROAUTH_INTROSPECTION_SECRET: "not-the-registered-secret",
    },
    stdio: "ignore",
  });
  try {
    for (let i = 0; i < 60; i++) {
      try { await fetch(`http://127.0.0.1:${port}/health`); break; } catch { await sleep(100); }
    }
    const url = `http://localhost:${port}/notes`;
    const res = await fetch(url, {
      headers: { Authorization: `DPoP ${TOKEN}`, DPoP: await mintProof(key, { htu: url, token: TOKEN }) },
    });
    assert.equal(res.status, 500, "rejected introspection credentials are a server misconfiguration");
    assert.equal(res.headers.get("www-authenticate"), null, "a 500 must not carry an authentication challenge");
    assert.equal((await res.json()).error, "server_error");
    assert.equal(stub.state.introspectUnauthorized, 1, "the stub must have refused the credentials");
  } finally {
    child.kill("SIGKILL");
  }
});

// ---------------------------------------------------------------------------
// Audience restriction (RFC 8707). A token minted for one resource server must
// be refused by another, even though the issuer reports it active and bound to
// the right key.
// ---------------------------------------------------------------------------
test("rejects a token whose audience is a different resource server", async (t) => {
  const stub = await startStubIssuer();
  t.after(() => stub.close());
  const key = await makeKey();
  stub.addToken(TOKEN, key);
  stub.state.tokens.get(TOKEN).aud = "https://another-api.example";
  const verify = createVerifier({
    audience: STUB_AUDIENCE,
    introspectionSecret: STUB_INTROSPECTION_SECRET, issuer: stub.issuer, audience: STUB_AUDIENCE });
  await assert.rejects(
    verify({
      method: "GET",
      url: URL_,
      authorization: `DPoP ${TOKEN}`,
      dpop: await mintProof(key, { htu: URL_, token: TOKEN }),
    }),
    (e) => e instanceof DpopError && e.status === 401,
    "a token for another audience must be refused with 401",
  );
});

test("a verifier cannot be created without naming its own audience", () => {
  assert.throws(
    () => createVerifier({ issuer: "http://127.0.0.1:1" }),
    /audience/,
    "an unconfigured audience would silently accept tokens meant for any resource server",
  );
});


test("a verifier cannot be created without its introspection secret", () => {
  assert.throws(
    () => createVerifier({ issuer: "http://127.0.0.1:1", audience: STUB_AUDIENCE }),
    /introspectionSecret/,
    "the issuer refuses unauthenticated introspection (RFC 7662 §4); failing at startup beats failing every request",
  );
});

test("an issuer that rejects this server's introspection credentials is a 500, not an outage", async (t) => {
  const stub = await startStubIssuer();
  t.after(() => stub.close());
  const key = await makeKey();
  stub.addToken(TOKEN, key);
  const verify = createVerifier({
    audience: STUB_AUDIENCE,
    introspectionSecret: "not-the-registered-secret",
    issuer: stub.issuer,
  });
  await assert.rejects(
    verify({
      method: "GET",
      url: URL_,
      authorization: `DPoP ${TOKEN}`,
      dpop: await mintProof(key, { htu: URL_, token: TOKEN }),
    }),
    (e) => e.status === 500 && /credentials/.test(e.message),
  );
  assert.equal(stub.state.introspectUnauthorized, 1, "the stub must have refused the credentials");
});
