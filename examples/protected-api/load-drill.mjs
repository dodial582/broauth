// The load harness behind the sizing numbers in this directory's README.
//
//   node load-drill.mjs mint 10 /tmp/pool.json     # real sessions, once
//   TARGET_RPS=1667 DURATION_S=60 WORKERS=10 \
//     node load-drill.mjs load /tmp/pool.json
//
// Committed because the README states measured constants for issuer load and
// latency, and a measurement nobody can re-run is one they have to take on
// trust.
//
// `mint` performs real OPAQUE register+login and keeps each DPoP key's seed,
// so a load worker in another process can rebuild the key with
// DpopKey.fromSeed - a wasm private key cannot cross a process boundary. It
// paces itself: LOGIN_RATE_LIMIT is 5 per 60s per path per IP, so ~5 sessions
// a minute, backing off on 429 rather than failing.
//
// `load` forks WORKERS processes because one Node process signing a fresh
// Ed25519 proof per request saturates well before the target rate. It reports
// achieved vs requested and says plainly when the generator could not keep
// up, rather than reporting a ceiling it did not actually reach.
import { readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import cluster from "node:cluster";
import os from "node:os";

const ISSUER = process.env.BROAUTH_ISSUER ?? "http://localhost:8080";
const API = process.env.API_BASE ?? "http://localhost:4000";
const WASM_DIR =
  process.env.BROAUTH_WASM_DIR ??
  new URL("../../sdk/broauth-client/vendor/", import.meta.url).pathname;

const wasm = await import(`${WASM_DIR}broauth_web.js`);
if (wasm.default) {
  try { await wasm.default(readFileSync(`${WASM_DIR}broauth_web_bg.wasm`)); } catch {}
}
const { DpopKey, login_start, register_start, generate_device_public_key } = wasm;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function postJson(path, body, headers = {}, retryOn429 = false) {
  for (let attempt = 0; ; attempt++) {
    const r = await fetch(`${ISSUER}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    });
    if (r.status === 429 && retryOn429) {
      if (attempt > 30) throw new Error(`${path}: still 429 after ${attempt} retries`);
      await sleep(61_000 - (Date.now() % 60_000)); // wait out the fixed window
      continue;
    }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(`${path} -> ${r.status} ${JSON.stringify(j)}`);
    return j;
  }
}

async function mint(count, out) {
  const pool = [];
  for (let i = 0; i < count; i++) {
    const email = `load-${Date.now().toString(36)}-${i}@example.com`;
    const password = "a perfectly good load-drill password";
    const rs = register_start(password);
    const r1 = await postJson("/v1/auth/register/start", { email, opaque_message1: rs.message1 }, {}, true);
    const rf = rs.finish(password, r1.opaque_message2);
    await postJson("/v1/auth/register/finish", {
      registration_id: r1.registration_id,
      opaque_message3: rf.message3,
      device_pk: generate_device_public_key(),
      claims: { role: "user" },
    }, {}, true);
    const ls = login_start(password);
    const s1 = await postJson("/v1/auth/login/start", { email, opaque_message1: ls.message1 }, {}, true);
    const lf = ls.finish(password, s1.opaque_message2);
    const seed = randomBytes(32).toString("base64url");
    const key = DpopKey.fromSeed(seed);
    const s2 = await postJson(
      "/v1/auth/login/finish",
      { login_id: s1.login_id, opaque_message3: lf.message3 },
      { DPoP: key.create_proof("POST", `${ISSUER}/v1/auth/login/finish`) },
      true,
    );
    pool.push({ seed, token: s2.session_id });
    console.error(`[mint] ${pool.length}/${count}`);
  }
  writeFileSync(out, JSON.stringify(pool, null, 2));
  console.log(`minted ${pool.length} sessions -> ${out}`);
}

const TARGET_RPS = Number(process.env.TARGET_RPS ?? 1667);
const DURATION_S = Number(process.env.DURATION_S ?? 60);
const WORKERS = Number(process.env.WORKERS ?? Math.max(2, os.cpus().length - 4));
const MAX_INFLIGHT = Number(process.env.MAX_INFLIGHT ?? 64);

async function loadPrimary(poolFile) {
  const pool = JSON.parse(readFileSync(poolFile, "utf8"));
  console.error(
    `[load] ${WORKERS} workers x ${(TARGET_RPS / WORKERS).toFixed(1)} req/s = ` +
      `${TARGET_RPS} req/s for ${DURATION_S}s, pool of ${pool.length}`,
  );
  const results = [];
  let ready = 0;
  for (let i = 0; i < WORKERS; i++) {
    const w = cluster.fork({
      DRILL_ROLE: "worker",
      WORKER_RPS: String(TARGET_RPS / WORKERS),
      POOL_FILE: poolFile,
    });
    // Without this, a worker dying before it reports just drains the
    // primary's event loop and the run exits 0 printing nothing.
    w.on("exit", (code, signal) => {
      if (!results.some((r) => r.tag === String(i))) {
        console.error(`[load] worker ${i} exited (code=${code} signal=${signal}) WITHOUT reporting`);
        process.exitCode = 1;
      }
    });
    w.on("message", (m) => {
      if (m.type === "ready") {
        if (++ready === WORKERS) {
          const startAt = Date.now() + 1500; // one shared start instant
          for (const id in cluster.workers) cluster.workers[id].send({ type: "go", startAt });
        }
      } else if (m.type === "result") {
        results.push({ ...m.payload, tag: String(i) });
        if (results.length === WORKERS) {
          const lat = results.flatMap((r) => r.lat).sort((a, b) => a - b);
          const codes = {};
          for (const r of results)
            for (const [k, v] of Object.entries(r.codes)) codes[k] = (codes[k] ?? 0) + v;
          const elapsed = Math.max(...results.map((r) => r.elapsed));
          const pct = (p) => +lat[Math.min(lat.length - 1, Math.ceil((p / 100) * lat.length) - 1)].toFixed(3);
          console.log(JSON.stringify({
            requested_rps: TARGET_RPS,
            achieved_rps: +(lat.length / elapsed).toFixed(1),
            generator_kept_up: lat.length / elapsed >= TARGET_RPS * 0.95,
            duration_s: +elapsed.toFixed(1),
            total_requests: lat.length,
            status_codes: codes,
            protected_request_ms: {
              p50: pct(50), p95: pct(95), p99: pct(99),
              max: +lat[lat.length - 1].toFixed(3),
            },
          }, null, 2));
          process.exit(0);
        }
      }
    });
  }
}

async function loadWorker() {
  const pool = JSON.parse(readFileSync(process.env.POOL_FILE, "utf8"));
  const sessions = pool.map(({ seed, token }) => ({ key: DpopKey.fromSeed(seed), token }));
  const rps = Number(process.env.WORKER_RPS);

  const one = async (s) => {
    const t0 = performance.now();
    const r = await fetch(`${API}/notes`, {
      headers: {
        Authorization: `DPoP ${s.token}`,
        DPoP: s.key.create_proof_with_ath("GET", `${API}/notes`, s.token),
      },
    });
    await r.text();
    return { ms: performance.now() - t0, status: r.status };
  };

  // Warm, so the steady state is measured rather than the cold-start miss.
  for (const s of sessions) await one(s);
  process.send({ type: "ready" });
  const startAt = await new Promise((res) =>
    process.on("message", (m) => m.type === "go" && res(m.startAt)),
  );
  const wait = startAt - Date.now();
  if (wait > 0) await sleep(wait);

  const lat = [];
  const codes = {};
  const started = Date.now();
  const interval = 1000 / rps;
  let issued = 0, inflight = 0;
  const pending = new Set();
  while (Date.now() - started < DURATION_S * 1000) {
    const due = started + issued * interval;
    if (due > Date.now()) { await sleep(Math.min(due - Date.now(), 5)); continue; }
    if (inflight >= MAX_INFLIGHT) { await Promise.race(pending); continue; }
    const s = sessions[issued % sessions.length];
    issued++; inflight++;
    const p = one(s)
      .then(({ ms, status }) => { lat.push(ms); codes[status] = (codes[status] ?? 0) + 1; })
      .catch((e) => { const k = String(e.message).slice(0, 24); codes[k] = (codes[k] ?? 0) + 1; })
      .finally(() => { inflight--; pending.delete(p); });
    pending.add(p);
  }
  await Promise.all(pending);
  // process.send is async; exiting immediately can truncate it.
  await new Promise((res) =>
    process.send({ type: "result", payload: { lat, codes, elapsed: (Date.now() - started) / 1000 } }, res),
  );
  process.exit(0);
}

if (process.env.DRILL_ROLE === "worker") {
  await loadWorker();
} else {
  const [cmd, a, b] = process.argv.slice(2);
  if (cmd === "mint") await mint(Number(a), b);
  else if (cmd === "load") await loadPrimary(a);
  else {
    console.error("usage: load-drill.mjs mint <count> <file> | load <file>");
    process.exit(2);
  }
}
