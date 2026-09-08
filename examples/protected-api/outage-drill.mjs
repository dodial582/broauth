// What does a resource server do when the issuer is UNAVAILABLE?
//
// The verifiers stop serving cached entries once the last SUCCESSFUL feed
// poll is older than `maxFeedStalenessMs` - "a cache you cannot invalidate is
// worse than no cache". That was a design choice; this measures what it
// actually costs, and whether the resource server's callers can tell an
// outage from a real authentication failure.
//
// Running it is what found three defects: the staleness check keyed on the
// last FAILURE (which every failing poll refreshed, so it never fired), a
// refused connection surfacing as 500, and a 503 carrying an
// `invalid_token` authentication challenge.
//
//   node outage-drill.mjs proxy                  # run the controllable proxy
//   node outage-drill.mjs run <mode> <pool.json> # drive the drill
//
// Modes, which are genuinely different failures:
//   feed-5xx      the feed route returns 503; introspection still works.
//   issuer-down   BroAuth is stopped: connection refused, nothing works.
//
// The proxy sits in front of BroAuth so `feed-5xx` can be induced without
// touching the server. Point the resource server at the proxy
// (BROAUTH_ISSUER=http://localhost:8081).
//
// A 503 from the protected API is the correct answer during an issuer
// outage. A 401 would be a defect: it tells a client to go and
// re-authenticate against an issuer that is down, turning one outage into a
// login stampede the moment it recovers.
import { readFileSync } from "node:fs";
import http from "node:http";
import { execFileSync } from "node:child_process";

const UPSTREAM = process.env.UPSTREAM ?? "http://localhost:8080";
const PROXY_PORT = Number(process.env.PROXY_PORT ?? 8081);
const API = process.env.API_BASE ?? "http://localhost:4000";
const WASM_DIR =
  process.env.BROAUTH_WASM_DIR ??
  new URL("../../sdk/broauth-client/vendor/", import.meta.url).pathname;

// ---------------------------------------------------------------- proxy ---
async function proxy() {
  let feedDown = false;
  http
    .createServer(async (req, res) => {
      const url = new URL(req.url, "http://x");
      if (url.pathname === "/__control") {
        feedDown = url.searchParams.get("feed") === "down";
        res.writeHead(200, { "content-type": "application/json" });
        return res.end(JSON.stringify({ feedDown }));
      }
      if (feedDown && url.pathname === "/v1/oidc/revocations") {
        res.writeHead(503, { "content-type": "application/json" });
        return res.end(JSON.stringify({ error: "feed_unavailable" }));
      }
      const chunks = [];
      for await (const c of req) chunks.push(c);
      try {
        const r = await fetch(`${UPSTREAM}${req.url}`, {
          method: req.method,
          headers: { ...req.headers, host: new URL(UPSTREAM).host },
          body: chunks.length ? Buffer.concat(chunks) : undefined,
          redirect: "manual",
        });
        const body = Buffer.from(await r.arrayBuffer());
        const h = {};
        r.headers.forEach((v, k) => {
          if (!["content-encoding", "transfer-encoding", "content-length"].includes(k)) h[k] = v;
        });
        res.writeHead(r.status, h);
        res.end(body);
      } catch {
        res.writeHead(502).end("upstream unreachable");
      }
    })
    .listen(PROXY_PORT, () => console.log(`[proxy] :${PROXY_PORT} -> ${UPSTREAM}`));
}

// ----------------------------------------------------------------- drill ---
async function run(mode, poolFile) {
  const wasm = await import(`${WASM_DIR}broauth_web.js`);
  if (wasm.default) {
    try { await wasm.default(readFileSync(`${WASM_DIR}broauth_web_bg.wasm`)); } catch {}
  }
  const pool = JSON.parse(readFileSync(poolFile, "utf8"));
  const sessions = pool.map(({ seed, token }) => ({
    key: wasm.DpopKey.fromSeed(seed),
    token,
  }));

  const call = async (s) => {
    try {
      const r = await fetch(`${API}/notes`, {
        headers: {
          Authorization: `DPoP ${s.token}`,
          DPoP: s.key.create_proof_with_ath("GET", `${API}/notes`, s.token),
        },
      });
      await r.text();
      return r.status;
    } catch {
      return "conn-refused";
    }
  };

  const control = (down) =>
    fetch(`http://localhost:${PROXY_PORT}/__control?feed=${down ? "down" : "up"}`)
      .then((r) => r.json())
      .catch(() => null);
  const compose = (...args) =>
    execFileSync("docker", ["compose", ...args], {
      cwd: "/home/mrdf/Projects/broauth",
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });

  const timeline = [];
  let phase = "healthy";
  const t0 = Date.now();
  const at = () => +((Date.now() - t0) / 1000).toFixed(1);
  let outageAt = null;
  let firstNon200 = null;
  let restoredAt = null;
  let recoveredAt = null;

  // 20 req/s for 75s: 0-15 healthy, 15 outage, 45 restore, to 75 recovery.
  const timer = setInterval(async () => {
    const s = sessions[Math.floor(Math.random() * sessions.length)];
    const status = await call(s);
    const sec = Math.floor((Date.now() - t0) / 1000);
    timeline.push({ sec, status, phase });
    if (phase === "outage" && firstNon200 === null && status !== 200) {
      firstNon200 = { at: at(), status };
    }
    if (phase === "restored" && recoveredAt === null && status === 200) {
      recoveredAt = at();
    }
  }, 50);

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  await sleep(15_000);

  phase = "outage";
  outageAt = at();
  if (mode === "feed-5xx") await control(true);
  else compose("stop", "broauth-server");

  await sleep(30_000);

  phase = "restored";
  restoredAt = at();
  if (mode === "feed-5xx") await control(false);
  else compose("start", "broauth-server");

  await sleep(30_000);
  clearInterval(timer);
  await sleep(500);

  const bucket = (p) => {
    const rows = timeline.filter((r) => r.phase === p);
    const counts = {};
    for (const r of rows) counts[r.status] = (counts[r.status] ?? 0) + 1;
    return counts;
  };
  console.log(JSON.stringify({
    mode,
    outage_induced_at_s: outageAt,
    first_non_200_at_s: firstNon200?.at ?? null,
    first_non_200_status: firstNon200?.status ?? null,
    seconds_served_from_cache_after_outage:
      firstNon200 ? +(firstNon200.at - outageAt).toFixed(1) : null,
    restored_at_s: restoredAt,
    first_200_after_restore_at_s: recoveredAt,
    recovery_seconds: recoveredAt ? +(recoveredAt - restoredAt).toFixed(1) : null,
    status_codes: { healthy: bucket("healthy"), outage: bucket("outage"), restored: bucket("restored") },
  }, null, 2));
}

const [cmd, ...rest] = process.argv.slice(2);
if (cmd === "proxy") await proxy();
else if (cmd === "run") await run(rest[0], rest[1]);
else {
  console.error("usage: outage-drill.mjs proxy | run <feed-5xx|issuer-down> <pool.json>");
  process.exit(2);
}
