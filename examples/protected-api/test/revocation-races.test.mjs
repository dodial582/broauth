// Controlled interleavings, real DPoP signatures. These tests do not claim
// live-stack or protocol-conformance evidence. Each repair was individually
// undone to prove a matching assertion fails, then restored and rerun GREEN.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVerifier } from '../dpop-verifier.mjs';
import { makeKey, mintProof, STUB_AUDIENCE, STUB_INTROSPECTION_SECRET, sleep } from './stub-issuer.mjs';

const token = 'isolated-regression-token';
const url = STUB_AUDIENCE + '/notes';
const json = (body, status = 200) => new Response(JSON.stringify(body), { status });
const empty = (since = 0) => ({ events: [], next_since: since, has_more: false, oldest_available: null, newest_available: null });
const event = { sequence_number: 1, event_type: 'account_disabled', subject_id: 'subject-1', occurred_at: '2026-01-01T00:00:00Z' };
const page = (e = event) => ({ events: [e], next_since: e.sequence_number, has_more: false, oldest_available: e.sequence_number, newest_available: e.sequence_number });
function deferred() { let resolve; const promise = new Promise(r => { resolve = r; }); return { promise, resolve }; }
async function until(fn) {
  const deadline = Date.now() + 2000;
  while (!fn()) { assert.ok(Date.now() < deadline, 'controlled interleaving did not reach its checkpoint'); await sleep(1); }
}
async function fixture(t, fetcher, opts = {}) {
  const key = await makeKey();
  const active = { active: true, sub: 'subject-1', exp: Math.floor(Date.now() / 1000) + 3600, aud: STUB_AUDIENCE, cnf: { jkt: key.jkt } };
  const verify = createVerifier({ issuer: 'http://isolated.test', audience: STUB_AUDIENCE,
    introspectionSecret: STUB_INTROSPECTION_SECRET, fetchImpl: (u, o) => fetcher(u, o, active),
    cache: { feedToken: 'isolated-test-feed', pollIntervalMs: 10, maxFeedStalenessMs: 60_000, ...opts } });
  t.after(() => verify.stop?.());
  // Compatibility with the base's misplaced global stop method, only in tests.
  t.after(() => createVerifier.stop?.());
  const call = async () => verify({ method: 'GET', url, authorization: 'DPoP ' + token,
    dpop: await mintProof(key, { htu: url, token }) });
  return { verify, call, active };
}

test('rolled-back sequence gaps do not reset a since=0 consumer forever', async t => {
  let feeds = 0;
  const f = await fixture(t, async (u, o, active) => u.includes('introspect') ? json(active) :
    json(++feeds === 1 ? empty() : page({ ...event, sequence_number: 3, subject_id: 'another-subject' })));
  await until(() => feeds === 1);
  await f.call();
  await until(() => feeds >= 2);
  assert.equal(f.verify.stats().feedCursor, 3, 'the consumer ignored a legitimate noncontiguous page');
  assert.equal(f.verify.stats().cacheSize, 1, 'an unrelated event flushed a valid token');
});

test('first cache insertion waits for the initial head seek', async t => {
  const seek = deferred();
  let started = false, activeNow = true;
  const f = await fixture(t, async (u, o, active) => {
    if (u.includes('introspect')) return json({ ...active, active: activeNow });
    if (!started) { started = true; return seek.promise; }
    return json(empty(1));
  });
  let settled = false;
  const request = f.call().then(v => { settled = true; return v; }, e => { settled = true; throw e; });
  // Attach immediately: a deliberately rejected request must not be unhandled.
  const outcome = request.then(v => ({ v }), e => ({ e }));
  try {
    await until(() => started);
    await sleep(40);
    assert.equal(settled, false, 'a token was cached while the initial seek could skip its invalidation');
    activeNow = false;
  } finally { seek.resolve(json(page())); }
  const result = await outcome;
  assert.ok(result.e, 'a token revoked during startup was accepted');
  assert.equal(f.verify.stats().cacheSize, 0);
});

test('a feed event fences a previously started introspection response', async t => {
  const held = deferred();
  let introspections = 0, deliverEvent = false, oldInfo;
  const f = await fixture(t, async (u, o, active) => {
    if (u.includes('introspect')) {
      introspections++;
      if (introspections === 1) { oldInfo = { ...active }; return held.promise; }
      return json({ active: false });
    }
    return json(deliverEvent ? page() : empty());
  });
  await until(() => f.verify.stats().feedPolls > 0);
  const outcome = f.call().then(v => ({ v }), e => ({ e }));
  await until(() => introspections === 1);
  deliverEvent = true;
  await until(() => f.verify.stats().feedEvents > 0);
  held.resolve(json(oldInfo));
  const result = await outcome;
  assert.ok(result.e, 'an active response predating the event re-cached the revoked token');
  assert.equal(f.verify.stats().cacheSize, 0);
  await assert.rejects(f.call(), /not active/);
});

test('an expired token cannot enter through a delayed active introspection response', async t => {
  const f = await fixture(t, async (u, o, active) => json(u.includes('introspect') ?
    { ...active, exp: Math.floor(Date.now() / 1000) - 1 } : empty()));
  await assert.rejects(f.call(), /expir/);
  assert.equal(f.verify.stats().cacheSize, 0);
});

test('a feed event also fences stale-if-error fallback already in flight', async t => {
  const held = deferred();
  let introspections = 0, deliverEvent = false;
  const f = await fixture(t, async (u, o, active) => {
    if (u.includes('introspect')) {
      introspections++;
      return introspections === 1 ? json(active) : held.promise;
    }
    return json(deliverEvent ? page() : empty());
  }, { maxFeedStalenessMs: -1 }); // force the fallback branch, not wall-clock scheduling
  await f.call();
  const outcome = f.call().then(v => ({ v }), e => ({ e }));
  await until(() => introspections === 2);
  deliverEvent = true;
  await until(() => f.verify.stats().feedEvents > 0);
  held.resolve(json({}, 503));
  const result = await outcome;
  assert.ok(result.e, 'a dropped cache entry was still served from a captured fallback reference');
  assert.equal(f.verify.stats().cacheSize, 0);
});

test('a delayed poll cannot overlap another cursor update', async t => {
  const held = deferred();
  let calls = 0;
  await fixture(t, async () => { calls++; return held.promise; });
  try {
    await until(() => calls === 1);
    await sleep(60); // six scheduled ticks while the first seek is pending
    assert.equal(calls, 1, 'overlapping feed requests can update the cursor out of order');
  } finally { held.resolve(json(empty())); }
});
