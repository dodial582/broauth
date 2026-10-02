#!/usr/bin/env node
// How long does a REVOKED grant keep being accepted by a resource server?
//
//   P = BROAUTH_FEED_POLL_MS      how often the verifier polls the revocation feed
//   A = BROAUTH_CACHE_MAX_AGE_MS  how long it may reuse a cached introspection
//
// The claim this exists to support is "first rejection observed within
// min(P,A) + d". Neither parameter alone bounds it: a feed poll can notice a
// revocation long before the cached decision expires, and an expired cache
// forces a fresh introspection before the next poll would have run. Whichever
// comes first ends it; d is the implementation's own overhead on top.
//
//   BROAUTH_ISSUER=http://localhost:18093 BROAUTH_RS_SECRET=... \
//   BROAUTH_FEED_TOKEN=... node scripts/revocation-bound-drill.mjs <P_ms> <A_ms> [repeats]
//
// It starts its own examples/protected-api/server.mjs so P and A are exactly
// what this invocation says, mints its own DPoP key (the SDK does not expose
// proofs for a token it issued), and prints one JSON sample per measurement.
// Nothing here is carried over from a previous run or report.
import { spawn } from "node:child_process";
import { randomBytes, createHash } from "node:crypto";

const ROOT = new URL("..", import.meta.url).pathname;
const ISSUER = process.env.BROAUTH_ISSUER ?? "http://localhost:8080";
const RS_SECRET = process.env.BROAUTH_RS_SECRET ?? "";
const FEED_TOKEN = process.env.BROAUTH_FEED_TOKEN ?? "";
const POLL_MS = Number(process.argv[2] ?? 5000);
const MAX_AGE_MS = Number(process.argv[3] ?? 3600000);
const REPEATS = Number(process.argv[4] ?? 3);
// A fresh port per run. Reusing one meant a previous run's API - still
// shutting down after SIGTERM - answered the readiness probe, and then died
// mid-measurement with ECONNREFUSED.
const API_PORT = Number(process.env.API_PORT ?? 4500 + Math.floor(Math.random() * 400));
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


// The issuer rate-limits registration and login per client IP. A harness that
// creates many accounts hits that limiter, and a 429 here is the HARNESS being
// throttled, never a result - so wait it out rather than record it.
async function postJson(path, body, headers = {}, { retries = 12 } = {}) {
    for (let attempt = 0; ; attempt += 1) {
        const r = await fetch(`${ISSUER}${path}`, {
            method: "POST",
            headers: { "content-type": "application/json", ...headers },
            body: JSON.stringify(body),
        });
        const j = await r.json().catch(() => ({}));
        if (r.status === 429 && attempt < retries) {
            await pause(Number(process.env.BROAUTH_DRILL_429_WAIT_MS ?? 15000));
            continue;
        }
        if (!r.ok) throw new Error(`${path} -> ${r.status} ${JSON.stringify(j)}`);
        return j;
    }
}

// Log in again as an EXISTING account. logout-all destroys the session but
// not the account, and registration costs two more rate-limited calls than a
// login does, so an account-wide path reuses its account across samples.
async function loginAgain(email, password) {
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

async function newSession() {
    const email = `bound-${randomBytes(5).toString("hex")}@example.com`;
    const password = "a perfectly good drill password";
    const rs = register_start(password);
    const r1 = await postJson("/v1/auth/register/start", {
        email,
        opaque_message1: rs.message1,
    });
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

// Mint an OIDC access token bound to a key WE hold. The SDK keeps its token
// key private, so a harness outside it cannot sign proofs for the token the
// SDK issued - and the protected API requires both the DPoP proof and an
// audience, so a bare login session is refused (401) no matter how live it is.
// Steps mirror sdk/broauth-client authorize(): cookie, redirect, exchange.
// The exchange MUST use a different key from the login session: `sessions`
// has a unique index on dpop_jkt where revoked_at is null.
async function oidcGrant(sess) {
    const redirectUri = `http://localhost:3000/bound-${randomBytes(6).toString("hex")}`;
    const reg = await fetch(`${ISSUER}/v1/oidc/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ client_name: "bound-drill", redirect_uris: [redirectUri] }),
    });
    if (!reg.ok) throw new Error(`register client -> ${reg.status}`);
    const client = await reg.json();
    const b64url = (b) => Buffer.from(b).toString("base64url");
    const verifier = b64url(randomBytes(48));
    const challenge = b64url(createHash("sha256").update(verifier).digest());
    const state = b64url(randomBytes(12));
    const query =
        `response_type=code&client_id=${encodeURIComponent(client.client_id)}` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid` +
        `&state=${state}&nonce=${b64url(randomBytes(12))}` +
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
        throw new Error(
            `the protected API exited (${JSON.stringify(apiExited)}): ${apiErr.join("").slice(-500)}`,
        );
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

// --- the invalidation paths, each measured through the resource server ----
async function selfRevoke({ key, token }) {
    const r = await fetch(`${ISSUER}/v1/token/revoke`, {
        method: "POST",
        headers: {
            Authorization: `DPoP ${token}`,
            DPoP: key.create_proof_with_ath("POST", `${ISSUER}/v1/token/revoke`, token),
        },
    });
    return r.status;
}

async function logoutAll({ key, token }) {
    const r = await fetch(`${ISSUER}/v1/logout-all`, {
        method: "POST",
        headers: {
            Authorization: `DPoP ${token}`,
            DPoP: key.create_proof_with_ath("POST", `${ISSUER}/v1/logout-all`, token),
        },
    });
    return r.status;
}

// Lockout is an invalidation path too: enough wrong passwords must kill the
// sessions that already exist, not merely refuse new logins.
// The login limiter is 5 attempts/minute per client IP, so an unpaced burst
// returns 429 and never reaches the 5 FAILED-PASSWORD threshold that triggers
// lockout: the first version of this measured the rate limiter, not lockout.
async function lockout(sess) {
    // OPAQUE detects a wrong password CLIENT-side: ls.finish() throws before
    // anything reaches the server, so "type the wrong password" never
    // increments failed_login_attempts. To make the SERVER reject a login we
    // send a well-formed message3 produced by a DIFFERENT account's flow:
    // same wire shape, wrong envelope, so verification fails server-side and
    // the attempt is counted - which is what lockout is counted from.
    const donorPassword = "a perfectly good drill password";
    const donorEmail = `donor-${randomBytes(5).toString("hex")}@example.com`;
    const drs = register_start(donorPassword);
    const dr1 = await postJson("/v1/auth/register/start", {
        email: donorEmail,
        opaque_message1: drs.message1,
    });
    const drf = drs.finish(donorPassword, dr1.opaque_message2);
    await postJson("/v1/auth/register/finish", {
        registration_id: dr1.registration_id,
        opaque_message3: drf.message3,
        device_pk: generate_device_public_key(),
        claims: { role: "user" },
    });
    const dls = login_start(donorPassword);
    const ds1 = await postJson("/v1/auth/login/start", {
        email: donorEmail,
        opaque_message1: dls.message1,
    });
    const donorMessage3 = dls.finish(donorPassword, ds1.opaque_message2).message3;

    const gap = Number(process.env.BROAUTH_LOCKOUT_GAP_MS ?? 13000);
    let last = 0;
    for (let i = 0; i < 6; i += 1) {
        if (i > 0) await pause(gap);
        const ls = login_start(donorPassword);
        const s1 = await postJson("/v1/auth/login/start", {
            email: sess.email,
            opaque_message1: ls.message1,
        });
        const key = new DpopKey();
        try {
            await postJson(
                "/v1/auth/login/finish",
                { login_id: s1.login_id, opaque_message3: donorMessage3 },
                { DPoP: key.create_proof("POST", `${ISSUER}/v1/auth/login/finish`) },
            );
            last = 200; // a wrong envelope must never authenticate
        } catch (e) {
            last = Number(String(e.message).match(/-> (\d+)/)?.[1] ?? 0);
        }
    }
    // 401/423 is the expected end state: rejected, account now locked.
    return last === 401 || last === 423 ? 204 : last;
}

async function rfc7009Revoke(grant) {
    // RFC 7009 2.1: a PUBLIC client authenticates by client_id in the body.
    const r = await fetch(`${ISSUER}/v1/oidc/revoke`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
            token: grant.token,
            client_id: grant.client.client_id,
        }).toString(),
    });
    return r.status;
}

const PATHS = {
    "rfc7009-revoke-access": rfc7009Revoke,
    "self-revoke-grant": selfRevoke,
    "logout-all": logoutAll,
    lockout,
};

// Optional background traffic against the SAME issuer, so the bound can be
// measured under load rather than only on an idle host. It deliberately hits
// a cheap unauthenticated endpoint: the point is to occupy the issuer's
// connection handling and database pool, not to measure that endpoint.
function startLoad(rps) {
    if (!rps) return { stop: () => {}, stats: () => ({ sent: 0, errors: 0 }) };
    let sent = 0;
    let errors = 0;
    let running = true;
    const workers = Math.min(16, Math.max(1, Math.round(rps / 10)));
    const perWorkerDelay = Math.max(1, Math.round(1000 / (rps / workers)));
    for (let w = 0; w < workers; w += 1) {
        (async () => {
            while (running) {
                try {
                    await fetch(`${ISSUER}/health`);
                    sent += 1;
                } catch {
                    errors += 1;
                }
                await pause(perWorkerDelay);
            }
        })();
    }
    return { stop: () => { running = false; }, stats: () => ({ sent, errors, workers, rps_target: rps }) };
}

const load = startLoad(Number(process.env.BROAUTH_BOUND_LOAD_RPS ?? 0));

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

    // Comma-separated, so the slow lockout path can be measured on its own
    // run without holding up the fast ones.
    const only = (process.env.BROAUTH_BOUND_ONLY ?? "").split(",").filter(Boolean);
    for (const [name, act] of Object.entries(PATHS)) {
        if (only.length && !only.includes(name)) continue;
        // One login session serves every sample of a token-scoped path: each
        // sample still mints its OWN grant, and revoking a grant does not
        // touch the session. Registration and login are rate-limited to
        // 5/minute per client IP (a product constant, deliberately not
        // tunable), so creating a fresh account per sample would make this
        // harness measure the limiter's pacing rather than the bound.
        // Account-wide paths (logout-all, lockout) destroy the session, so
        // they still need a new one each time and run at the limiter's pace.
        const accountWide = name === "logout-all" || name === "lockout";
        // lockout ends with the account locked, so it cannot reuse one.
        const reusableAccount = name === "logout-all";
        let shared = accountWide ? null : await newSession();
        let account = reusableAccount ? await newSession() : null;
        for (let i = 0; i < REPEATS; i += 1) {
            const sess = reusableAccount
                ? (i === 0 ? account : await loginAgain(account.email, account.password))
                : accountWide
                  ? await newSession()
                  : shared;
            const grant = await oidcGrant(sess);
            // Every path acts on the same user; the API is always called with
            // the audience-bound OIDC access token, which is the thing a
            // relying party actually holds.
            grant.sess = sess;
            // Prime the cache: the state a revocation actually has to defeat
            // is an ALREADY CACHED accept decision, not a cold verifier.
            const warm = await callApi(grant);
            if (warm !== 200) {
                out({ path: name, sample: i, skipped: `api answered ${warm} before the action` });
                await pause(2000);
                continue;
            }
            // logout-all and lockout are account-wide and are driven through
            // the interactive session; the token-scoped paths act on the grant.
            const target = name === "logout-all" || name === "lockout" ? sess : grant;
            const tStart = Date.now();
            const status = await act(target);
            // Time from the moment the invalidating action COMPLETED. Lockout
            // needs 5 paced wrong-password attempts (the limiter is 5/min), so
            // timing from before the action would report the pacing.
            const t0 = Date.now();
            if (status >= 400) {
                out({
                    path: name,
                    sample: i,
                    poll_ms: POLL_MS,
                    max_age_ms: MAX_AGE_MS,
                    action_status: status,
                    not_measured: "the invalidating action itself did not succeed",
                    action_ms: t0 - tStart,
                });
                await pause(1000);
                continue;
            }
            let rejected = null;
            let polls = 0;
            const budget = Math.min(Math.max(POLL_MS, 1000), MAX_AGE_MS) + 45000;
            for (;;) {
                polls += 1;
                const s = await callApi(grant);
                if (s === 401 || s === 403) {
                    rejected = Date.now() - t0;
                    break;
                }
                if (Date.now() - t0 > budget) break;
                await pause(50);
            }
            out({
                path: name,
                sample: i,
                poll_ms: POLL_MS,
                max_age_ms: MAX_AGE_MS,
                action_status: status,
                action_ms: t0 - tStart,
                first_rejection_ms: rejected,
                api_calls: polls,
                timed_out: rejected === null,
            });
            await pause(Number(process.env.BROAUTH_DRILL_PACE_MS ?? 2000));
        }
    }
} finally {
    const stats = load.stats();
    if (stats.sent || stats.errors) out({ step: "background-load", ...stats });
    load.stop();
    child.kill("SIGTERM");
}
