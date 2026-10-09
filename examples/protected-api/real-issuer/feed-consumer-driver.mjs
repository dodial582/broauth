// Drives the SHIPPED dpop-verifier.mjs, unmodified, against a REAL issuer's
// revocation feed, and reports every feed request it made. Used by
// crates/broauth-server/tests/feed_consumer_contract_tests.rs. Not a test on
// its own (it is deliberately outside test/, so `node --test` never runs it).
//
// Protocol on stdio: prints "ready" once the verifier has seeked to the feed
// head; reads one line, the target sequence number; prints one JSON line
// {requests, cursor, reached} and exits. Observes only through `fetchImpl`.
import { createInterface } from "node:readline";
import { createVerifier } from "../dpop-verifier.mjs";

const issuer = process.env.ISSUER;
const feedToken = process.env.FEED_TOKEN;
if (!issuer || !feedToken) throw new Error("ISSUER and FEED_TOKEN are required");

const requests = [];
async function recordingFetch(url, options) {
  const res = await fetch(url, options);
  const u = new URL(url);
  const entry = {
    since: Number(u.searchParams.get("since")),
    generation_sent: u.searchParams.has("generation"),
    status: res.status,
  };
  try {
    const body = await res.clone().json();
    entry.next_since = body.next_since ?? null;
    entry.error = body.error ?? null;
  } catch {
    // Not JSON; the status is the record.
  }
  if (u.pathname === "/v1/oidc/revocations") requests.push(entry);
  return res;
}

const verifier = createVerifier({
  issuer,
  audience: "https://feed-contract.test",
  introspectionSecret: "this-driver-never-introspects",
  fetchImpl: recordingFetch,
  cache: { feedToken, pollIntervalMs: 100 },
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Ready once the head probe (since=0&limit=1) has been answered.
for (let i = 0; i < 300 && !requests.some((r) => r.status === 200); i++) await sleep(20);
process.stdout.write("ready\n");

const target = Number(
  await new Promise((resolve) => createInterface({ input: process.stdin }).once("line", resolve)),
);
// The consumer's cursor is the next_since of its last successful page.
const cursor = () => {
  const ok = requests.filter((r) => r.status === 200 && r.next_since !== null);
  return ok.length ? ok[ok.length - 1].next_since : 0;
};
const deadline = Date.now() + 15_000;
while (Date.now() < deadline && cursor() < target) await sleep(50);

verifier.stop();
process.stdout.write(
  JSON.stringify({ requests, cursor: cursor(), reached: cursor() >= target }) + "\n",
);
process.exit(0);
