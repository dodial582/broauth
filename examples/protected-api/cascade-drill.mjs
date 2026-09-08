// Does a feed-only outage at ONE resource server take down others?
//
// The hypothesis, from the outage drill's own finding: when the feed goes
// away, a caching resource server correctly stops trusting its cache and
// introspects every request instead. Its load on BroAuth jumps from
// `T/A + R/P` (fractions of a request per second) to its FULL protected
// request rate. BroAuth's global "cheap" service-protection bucket refills at
// 160/s and is shared by every caller, so past that point the fallback surge
// sheds traffic belonging to services that were never affected.
//
// That is a positive feedback loop: feed degrades -> fallback stampede ->
// global bucket sheds -> everything fails, including the feed poll retries.
//
//   node cascade-drill.mjs        # RS-A and RS-B must already be running
//
// Setup this expects:
//   RS-A  :4000  cached,   BROAUTH_ISSUER=http://localhost:8081 (the proxy)
//   RS-B  :4001  uncached, BROAUTH_ISSUER=http://localhost:8080 (direct)
//   proxy :8081  outage-drill.mjs proxy
//
// RS-B is the bystander: its own feed is never touched, its own traffic never
// changes, and it talks to BroAuth directly. If it starts failing, the cascade
// is real and it is RS-A's fallback that caused it.
import { readFileSync } from "node:fs";

const PROXY = process.env.PROXY ?? "http://localhost:8081";
const A = process.env.RS_A ?? "http://localhost:4000";
const B = process.env.RS_B ?? "http://localhost:4001";
const RPS_A = Number(process.env.RPS_A ?? 200);
const RPS_B = Number(process.env.RPS_B ?? 20);
const WASM_DIR =
  process.env.BROAUTH_WASM_DIR ??
  new URL("../../sdk/broauth-client/vendor/", import.meta.url).pathname;

const wasm = await import(`${WASM_DIR}broauth_web.js`);
if (wasm.default) {
  try { await wasm.default(readFileSync(`${WASM_DIR}broauth_web_bg.wasm`)); } catch {}
}
const pool = JSON.parse(readFileSync(process.argv[2], "utf8")).map(({ seed, token }) => ({
  key: wasm.DpopKey.fromSeed(seed),
  token,
}));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function driver(base, rps, label) {
  const codes = { healthy: {}, outage: {}, restored: {} };
  let phase = "healthy";
  let stop = false;
  const tick = async () => {
    const s = pool[Math.floor(Math.random() * pool.length)];
    let status;
    try {
      const r = await fetch(`${base}/notes`, {
        headers: {
          Authorization: `DPoP ${s.token}`,
          DPoP: s.key.create_proof_with_ath("GET", `${base}/notes`, s.token),
        },
      });
      await r.text();
      status = r.status;
    } catch {
      status = "conn-error";
    }
    codes[phase][status] = (codes[phase][status] ?? 0) + 1;
  };
  const interval = 1000 / rps;
  (async () => {
    let issued = 0;
    const started = Date.now();
    while (!stop) {
      const due = started + issued * interval;
      const now = Date.now();
      if (due > now) await sleep(Math.min(due - now, 5));
      if (Date.now() < due) continue;
      issued++;
      void tick();
    }
  })();
  return {
    label,
    codes,
    setPhase: (p) => { phase = p; },
    stop: () => { stop = true; },
  };
}

const stats = (base) => fetch(`${base}/stats`).then((r) => r.json()).catch(() => ({}));
const control = (down) =>
  fetch(`${PROXY}/__control?feed=${down ? "down" : "up"}`).then((r) => r.json());

const a = driver(A, RPS_A, "RS-A (cached, feed dies)");
const b = driver(B, RPS_B, "RS-B (bystander: own feed fine, traffic unchanged)");

const beforeA = await stats(A);
await sleep(15_000);
const healthyA = await stats(A);

a.setPhase("outage"); b.setPhase("outage");
await control(true);
await sleep(30_000);
const outageA = await stats(A);

a.setPhase("restored"); b.setPhase("restored");
await control(false);
await sleep(20_000);
a.stop(); b.stop();
await sleep(500);
const endA = await stats(A);

const pct = (o) => {
  const tot = Object.values(o).reduce((x, y) => x + y, 0);
  const ok = o["200"] ?? 0;
  return tot ? +((ok / tot) * 100).toFixed(1) : null;
};
console.log(JSON.stringify({
  rps: { A: RPS_A, B: RPS_B },
  "RS-A introspections": {
    healthy_15s: healthyA.introspections - beforeA.introspections,
    outage_30s: outageA.introspections - healthyA.introspections,
    restored_20s: endA.introspections - outageA.introspections,
  },
  "RS-A introspections/s during outage":
    +((outageA.introspections - healthyA.introspections) / 30).toFixed(1),
  global_cheap_refill_per_s: 160,
  "RS-A": { codes: a.codes, pct_200: { healthy: pct(a.codes.healthy), outage: pct(a.codes.outage), restored: pct(a.codes.restored) } },
  "RS-B": { codes: b.codes, pct_200: { healthy: pct(b.codes.healthy), outage: pct(b.codes.outage), restored: pct(b.codes.restored) } },
}, null, 2));
