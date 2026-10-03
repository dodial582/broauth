// How many OTHER cache entries does revoking ONE grant evict?
//
//   BROAUTH_ISSUER=http://localhost:18094 BROAUTH_RS_SECRET=... \
//     BROAUTH_FEED_TOKEN=... node scripts/revocation-fanout-drill.mjs [grants]
//
// `revoke.rs` writes `token_revoked` with `subject_id` = the USER, and its
// `set_payload` names the client but NOT the grant. A consumer therefore
// cannot tell WHICH of that user's tokens died, and both shipped verifiers
// respond the only way that is safe: drop every cached entry for that subject
// (`dropSubject` in dpop-verifier.mjs, `_drop_subject` in verify_dpop.py).
//
// That is correctness-preserving and it is over-broad. This measures the
// cost: one user holds N grants from N DIFFERENT clients, all cached and all
// valid; one client revokes its own grant; the other N-1 are counted as they
// come back. The number that matters is introspections caused by entries that
// did not need to be evicted - ideally zero.
//
// It starts its own examples/protected-api/server.mjs so the cache
// parameters are known: a short poll so the feed (not the lease) is what
// invalidates, and a long max age so nothing expires on its own.
import { spawn } from "node:child_process";
import { randomBytes, createHash } from "node:crypto";

const ROOT = new URL("..", import.meta.url).pathname;
const ISSUER = process.env.BROAUTH_ISSUER ?? "http://localhost:8080";
const RS_SECRET = process.env.BROAUTH_RS_SECRET ?? "";
const FEED_TOKEN = process.env.BROAUTH_FEED_TOKEN ?? "";
const GRANTS = Number(process.argv[2] ?? 3);
const POLL_MS = Number(process.env.BROAUTH_FEED_POLL_MS ?? 1000);
const MAX_AGE_MS = Number(process.env.BROAUTH_CACHE_MAX_AGE_MS ?? 3600000);
const API_PORT = Number(process.env.API_PORT ?? 4900 + Math.floor(Math.random() * 90));
const API = `http://localhost:${API_PORT}`;
const RS_ID = process.env.BROAUTH_RS_ID ?? API;

const wasm = await import(`${ROOT}sdk/broauth-client/vendor/broauth_web.js`);
if (wasm.default) {
    const { readFile } = await import("node:fs/promises");
    await wasm.default(await readFile(`${ROOT}sdk/broauth-client/vendor/broauth_web_bg.wasm`));
}
const { DpopKey, login_start, register_start, generate_device_public_key } = wasm;

const out = (o) => console.log(JSON.stringify(o));
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

async function postJson(path, body, headers = {}, { retries = 12 } = {}) {
    for (let attempt = 0; ; attempt += 1) {
        const r = await fetch(`${ISSUER}${path}`, {
            method: "POST",
            headers: { "content-type": "application/json", ...headers },
            body: JSON.stringify(body),
        });
        const j = await r.json().catch(() => ({}));
        // A 429 is the HARNESS being throttled by the per-IP login limiter,
        // never a result. Wait it out.
        if (r.status === 429 && attempt < retries) {
            await pause(Number(process.env.BROAUTH_DRILL_429_WAIT_MS ?? 15000));
            continue;
        }
        if (!r.ok) throw new Error(`${path} -> ${r.status} ${JSON.stringify(j)}`);
        return j;
    }
}

async function newSession() {
    const email = `fanout-${randomBytes(5).toString("hex")}@example.com`;
    const password = "a perfectly good drill password";
    const rs = register_start(password);
    const r1 = await postJson("/v1/auth/register/start", { email, opaque_message1: rs.message1 });
    const rf = rs.finish(password, r1.opaque_message2);
    await postJson("/v1/auth/register/finish", {
        registration_id: r1.registration_id,
        opaque_message3: rf.message3,
        device_pk: generate_device_public_key(),
        claims: { role: "user" },
    });
    const ls = login_start(password);
    const s1 = await postJson("/v1/auth/login/start", { email, opaque_message1: ls.message1 });
    const lf = ls.finish(password, s1.opaque_message2);
    const key = new DpopKey();
    const s2 = await postJson(
        "/v1/auth/login/finish",
        { login_id: s1.login_id, opaque_message3: lf.message3 },
        { DPoP: key.create_proof("POST", `${ISSUER}/v1/auth/login/finish`) },
    );
    return { key, token: s2.session_id, email, password };
}

// One grant from its OWN newly registered client, so the drill really is
// measuring cross-CLIENT eviction and not two tokens of one client.
async function oidcGrant(sess) {
    const redirectUri = `http://localhost:3000/fanout-${randomBytes(6).toString("hex")}`;
    const reg = await fetch(`${ISSUER}/v1/oidc/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ client_name: "fanout-drill", redirect_uris: [redirectUri] }),
    });
    if (!reg.ok) throw new Error(`register client -> ${reg.status}`);
    const client = await reg.json();
    const b64url = (b) => Buffer.from(b).toString("base64url");
    const verifier = b64url(randomBytes(48));
    const challenge = b64url(createHash("sha256").update(verifier).digest());
    const query =
        `response_type=code&client_id=${encodeURIComponent(client.client_id)}` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid` +
        `&state=${b64url(randomBytes(12))}&nonce=${b64url(randomBytes(12))}` +
        `&code_challenge=${challenge}&code_challenge_method=S256` +
        `&resource=${encodeURIComponent(RS_ID)}`;
    const complete = await fetch(`${ISSUER}/v1/oidc/authorize/complete?${query}`, {
        method: "POST",
        redirect: "manual",
        headers: {
            DPoP: sess.key.create_proof_with_ath(
                "POST",
                `${ISSUER}/v1/oidc/authorize/complete`,
                sess.token,
            ),
            Authorization: `DPoP ${sess.token}`,
        },
    });
    const setCookie = complete.headers.get("set-cookie");
    if (!setCookie) throw new Error(`authorize/complete -> ${complete.status}`);
    const redirected = await fetch(`${ISSUER}/v1/oidc/authorize?${query}`, {
        redirect: "manual",
        headers: { Cookie: setCookie.split(";")[0] },
    });
    const location = redirected.headers.get("location");
    if (!location) throw new Error(`authorize -> ${redirected.status}`);
    const code = new URL(location).searchParams.get("code");
    if (!code) throw new Error(`no code: ${location}`);
    const tokenKey = new DpopKey();
    const tokenRes = await fetch(`${ISSUER}/v1/oidc/token`, {
        method: "POST",
        headers: {
            "content-type": "application/x-www-form-urlencoded",
            DPoP: tokenKey.create_proof("POST", `${ISSUER}/v1/oidc/token`),
        },
        body: new URLSearchParams({
            grant_type: "authorization_code",
            code,
            redirect_uri: redirectUri,
            client_id: client.client_id,
            code_verifier: verifier,
        }),
    });
    const tokens = await tokenRes.json();
    if (!tokenRes.ok) throw new Error(`token -> ${tokenRes.status} ${JSON.stringify(tokens)}`);
    return { key: tokenKey, token: tokens.access_token, refresh: tokens.refresh_token, client };
}

async function callApi({ key, token }) {
    if (apiExited) {
        throw new Error(`the protected API exited: ${apiErr.join("").slice(-500)}`);
    }
    const r = await fetch(`${API}/notes`, {
        headers: {
            Authorization: `DPoP ${token}`,
            DPoP: key.create_proof_with_ath("GET", `${API}/notes`, token),
        },
    });
    await r.text();
    return r.status;
}

const stats = async () => (await fetch(`${API}/stats`)).json();

const child = spawn(process.execPath, ["examples/protected-api/server.mjs"], {
    cwd: ROOT,
    env: {
        ...process.env,
        API_PORT: String(API_PORT),
        API_AUDIENCE: RS_ID,
        BROAUTH_ISSUER: ISSUER,
        BROAUTH_INTROSPECTION_SECRET: RS_SECRET,
        BROAUTH_REVOCATION_FEED_TOKEN: FEED_TOKEN,
        BROAUTH_FEED_POLL_MS: String(POLL_MS),
        BROAUTH_CACHE_MAX_AGE_MS: String(MAX_AGE_MS),
    },
    stdio: ["ignore", "pipe", "pipe"],
});
const apiErr = [];
let apiExited = null;
child.stderr.on("data", (d) => apiErr.push(String(d)));
child.on("exit", (code, signal) => {
    apiExited = { code, signal };
});

try {
    let up = false;
    for (let i = 0; i < 60 && !up; i += 1) {
        try {
            const r = await fetch(`${API}/notes`);
            up = r.status === 401 || r.status === 200;
        } catch {
            /* not listening yet */
        }
        if (!up) await pause(250);
    }
    if (!up) {
        out({ error: "protected API did not start", stderr: apiErr.join("").slice(0, 1500) });
        process.exit(1);
    }

    const sess = await newSession();
    const grants = [];
    for (let i = 0; i < GRANTS; i += 1) grants.push(await oidcGrant(sess));

    // Warm every entry. An already-cached ACCEPT is the state a revocation
    // has to defeat, and the state the eviction cost is paid on.
    const warm = [];
    for (const g of grants) warm.push(await callApi(g));
    if (warm.some((s) => s !== 200)) {
        out({ error: "not every grant was accepted before the revocation", warm });
        process.exit(1);
    }
    const afterWarm = await stats();
    out({
        step: "warm",
        grants: GRANTS,
        clients: grants.map((g) => g.client.client_id),
        statuses: warm,
        introspections: afterWarm.introspections,
        cache_hits: afterWarm.cacheHits,
    });

    // ONE client revokes ITS OWN grant. Nothing about the others changed.
    const victim = grants[0];
    const revoke = await fetch(`${ISSUER}/v1/oidc/revoke`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
            token: victim.token,
            client_id: victim.client.client_id,
        }).toString(),
    });
    out({ step: "revoke", status: revoke.status, client: victim.client.client_id });

    // Wait for the feed to land, detected on the victim itself.
    const t0 = Date.now();
    let victimStatus = 200;
    while (Date.now() - t0 < 30000) {
        victimStatus = await callApi(victim);
        if (victimStatus !== 200) break;
        await pause(50);
    }
    const afterVictim = await stats();
    out({
        step: "victim-rejected",
        status: victimStatus,
        ms: Date.now() - t0,
        introspections: afterVictim.introspections,
    });

    // THE MEASUREMENT. Every survivor is still valid and was cached before
    // the revocation. Any introspection here is work the event's granularity
    // caused, not work the revocation needed.
    const before = await stats();
    const survivorStatuses = [];
    for (const g of grants.slice(1)) survivorStatuses.push(await callApi(g));
    const after = await stats();
    const extra = after.introspections - before.introspections;
    out({
        step: "survivors",
        count: grants.length - 1,
        statuses: survivorStatuses,
        all_still_accepted: survivorStatuses.every((s) => s === 200),
        cache_hits_delta: after.cacheHits - before.cacheHits,
        unnecessary_introspections: extra,
        per_surviving_grant: (extra / (grants.length - 1)).toFixed(3),
    });

    // Second pass: the survivors are cached again, so the cost is paid once
    // per revocation, not on every subsequent request.
    const before2 = await stats();
    for (const g of grants.slice(1)) await callApi(g);
    const after2 = await stats();
    out({
        step: "survivors-second-pass",
        introspections: after2.introspections - before2.introspections,
        cache_hits_delta: after2.cacheHits - before2.cacheHits,
    });
} finally {
    child.kill("SIGTERM");
}
