#!/usr/bin/env node
// Drive every revocation path against a running stack and print one JSON
// object per step: the HTTP status, what the feed said, and the cursor state.
//
//   BROAUTH_ISSUER=http://localhost:18093 \
//   BROAUTH_FEED_TOKEN=... node scripts/revocation-flows.mjs <step>
//
// Steps: `session` (register a client + user, log in, mint an OIDC grant and
// print its tokens), `revoke-access`, `revoke-refresh`, `logout-all`,
// `feed` (one poll), `probe` (is this access token still accepted?).
//
// Why a script and not ad-hoc curl: every number this repo publishes about
// revocation has to be re-measurable by someone else, and an OPAQUE login
// cannot be driven by curl. Output is JSON on stdout so a shell drill can
// parse it; nothing secret is printed except the tokens this process just
// minted for itself, which die with the disposable stack.
import { createBroauthClient } from "../sdk/broauth-client/dist/index.js";
import { randomBytes } from "node:crypto";

const ISSUER = process.env.BROAUTH_ISSUER ?? "http://localhost:8080";
const FEED_TOKEN = process.env.BROAUTH_FEED_TOKEN ?? "";

const out = (o) => console.log(JSON.stringify(o));

async function feed({ since, generation }) {
    const url = new URL(`${ISSUER}/v1/oidc/revocations`);
    if (since !== undefined) url.searchParams.set("since", String(since));
    if (generation) url.searchParams.set("generation", generation);
    const res = await fetch(url, {
        headers: FEED_TOKEN ? { authorization: `Bearer ${FEED_TOKEN}` } : {},
    });
    let body = null;
    try {
        body = await res.json();
    } catch {
        body = null;
    }
    return { status: res.status, body };
}

const pause = (ms) => new Promise((r) => setTimeout(r, ms));

async function newSession() {
    // A redirect_uri must be globally unique across clients in BroAuth, so a
    // fixed one registers once and then fails for every later session.
    const redirectUri = `http://localhost:3000/drill-${randomBytes(6).toString("hex")}`;
    const reg = await fetch(`${ISSUER}/v1/oidc/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ client_name: "revocation-drill", redirect_uris: [redirectUri] }),
    });
    if (!reg.ok) throw new Error(`client registration failed: HTTP ${reg.status} ${await reg.text()}`);
    const client = await reg.json();
    const email = `drill-${randomBytes(4).toString("hex")}@example.com`;
    const password = randomBytes(16).toString("hex");
    const auth = await createBroauthClient({ issuer: ISSUER });
    await auth.register(email, password);
    await auth.login(email, password);
    // RFC 8707 resource indicator. Without it the access token carries no
    // audience, and introspection by the resource server answers active:false
    // for a perfectly live token - which would make every "time to rejection"
    // below a measurement of nothing.
    const tokens = await auth.authorize({
        clientId: client.client_id,
        redirectUri,
        ...(RS_ID ? { resource: RS_ID } : {}),
    });
    return { client, email, password, tokens, auth };
}

async function revoke(token, client) {
    // Dynamic registration here yields a PUBLIC client (no client_secret), so
    // RFC 6749 §2.3.1 client_id-in-the-body is the applicable authentication,
    // not Basic. Sending Basic with an empty secret is correctly refused with
    // invalid_client, which is a server behaviour worth keeping, not a bug to
    // work around.
    const body = new URLSearchParams({ token, client_id: client.client_id });
    const headers = { "content-type": "application/x-www-form-urlencoded" };
    if (client.client_secret) {
        body.delete("client_id");
        headers.authorization =
            "Basic " +
            Buffer.from(
                `${encodeURIComponent(client.client_id)}:${encodeURIComponent(client.client_secret)}`,
            ).toString("base64");
    }
    const res = await fetch(`${ISSUER}/v1/oidc/revoke`, {
        method: "POST",
        headers,
        body: body.toString(),
    });
    return { status: res.status, body: await res.text() };
}

// Is this grant still accepted? The session's own DPoP-authenticated call is
// the consumer-visible answer and needs no extra credentials: 200 while the
// grant lives, 401 once it is revoked. (/v1/oidc/introspect would need
// resource-server credentials from scripts/add-resource-server.mjs, which is
// a different subject than revocation.)
// Introspect a specific token (RFC 7662). This is the only probe that can
// speak about the OIDC grant itself: `auth.fetch` carries the SDK's LOGIN
// session, which is a different grant and is correctly unaffected when a
// client revokes its OAuth tokens - an earlier version of this harness
// measured that and would have reported "revocation did nothing".
const RS_ID = process.env.BROAUTH_RS_ID ?? "";
const RS_SECRET = process.env.BROAUTH_RS_SECRET ?? "";

async function introspect(token) {
    const basic = Buffer.from(
        `${encodeURIComponent(RS_ID)}:${encodeURIComponent(RS_SECRET)}`,
    ).toString("base64");
    const res = await fetch(`${ISSUER}/v1/oidc/introspect`, {
        method: "POST",
        headers: {
            "content-type": "application/x-www-form-urlencoded",
            authorization: `Basic ${basic}`,
        },
        body: new URLSearchParams({ token, resource: RS_ID }).toString(),
    });
    let body = null;
    try {
        body = await res.json();
    } catch {
        body = null;
    }
    return { status: res.status, active: body?.active ?? null, body };
}

// Every "time to rejection" this drill reports is read through introspection,
// so introspection has to work FIRST. Without a registered resource server it
// answers 401 invalid_client to every call; the polls below then never see
// active:false and time out after ~190 attempts, which reads exactly like
// "revocation did not take effect". That happened (live-verify, 2026-10-08):
// the product was fine and the probe measured nothing. So refuse to measure.
const RS_HELP =
    "set BROAUTH_RS_ID and BROAUTH_RS_SECRET to a registered resource server: " +
    "`node scripts/add-resource-server.mjs <its URL>` prints the secret once, then restart " +
    "the coordinator (the registry is read at startup) and use that URL as BROAUTH_RS_ID";

function refuse(reason) {
    console.error(`revocation-flows: cannot measure revocation - ${reason}.\n  Fix: ${RS_HELP}.`);
    process.exit(3);
}

function requireIntrospectionCredentials() {
    const missing = [
        ["BROAUTH_RS_ID", RS_ID],
        ["BROAUTH_RS_SECRET", RS_SECRET],
    ]
        .filter(([, value]) => !value)
        .map(([name]) => name);
    if (missing.length) refuse(`${missing.join(" and ")} not set`);
}

// A LIVE token must introspect as 200 + active:true before anything is
// revoked; anything else means the probe cannot tell live from revoked.
async function requireWorkingIntrospection(liveToken) {
    const r = await introspect(liveToken);
    if (r.status !== 200 || r.active !== true) {
        const what = r.body?.error ? ` ${r.body.error}` : "";
        refuse(
            `introspecting a token that was just issued answered HTTP ${r.status}${what}, ` +
                `active=${r.active} (expected 200, active=true)`,
        );
    }
    return r;
}

// Poll introspection until the token reads inactive.
async function tokenDeadAfter(token, { budgetMs = 20000, intervalMs = 100 } = {}) {
    const t0 = Date.now();
    let polls = 0;
    for (;;) {
        const r = await introspect(token);
        polls += 1;
        if (r.status === 200 && r.active === false) {
            return { ms: Date.now() - t0, polls, status: r.status };
        }
        if (Date.now() - t0 > budgetMs) {
            return { ms: null, polls, status: r.status, active: r.active, timedOut: true };
        }
        await new Promise((r2) => setTimeout(r2, intervalMs));
    }
}

async function probe(auth) {
    const res = await auth.fetch("/v1/me");
    return { status: res.status, live: res.status === 200 };
}

// Poll until the grant is REJECTED, and only 401/403 counts. An unthrottled
// loop trips the per-account rate limiter and returns 429 within a few
// milliseconds, which is not a revocation and must never be reported as one:
// the first version of this harness measured exactly that. Between polls we
// wait `intervalMs`, and a 429 is retried after a longer pause rather than
// being believed.
async function timeToRejection(auth, { budgetMs = 20000, intervalMs = 200 } = {}) {
    const t0 = Date.now();
    let polls = 0;
    let throttled = 0;
    for (;;) {
        const res = await auth.fetch("/v1/me");
        polls += 1;
        if (res.status === 401 || res.status === 403) {
            return { ms: Date.now() - t0, status: res.status, polls, throttled };
        }
        if (res.status === 429) {
            throttled += 1;
            await new Promise((r) => setTimeout(r, 1000));
        } else {
            await new Promise((r) => setTimeout(r, intervalMs));
        }
        if (Date.now() - t0 > budgetMs) {
            return { ms: null, status: res.status, polls, throttled, timedOut: true };
        }
    }
}

const step = process.argv[2] ?? "session";

if (step === "feed") {
    const since = process.argv[3] !== undefined ? Number(process.argv[3]) : undefined;
    const generation = process.argv[4];
    out({ step: "feed", since, generation, ...(await feed({ since, generation })) });
} else if (step === "full") {
    requireIntrospectionCredentials();
    const before = await feed({});
    const s1 = await newSession();
    out({
        step: "session",
        client_id: s1.client.client_id,
        public_client: !s1.client.client_secret,
        access_token: s1.tokens.access_token,
        refresh_token: s1.tokens.refresh_token,
        feed_before: before,
    });
    out({
        step: "introspect-before-revoke",
        ...(await requireWorkingIntrospection(s1.tokens.access_token)),
    });

    const t_a = Date.now();
    const r = await revoke(s1.tokens.access_token, s1.client);
    const d1 = await tokenDeadAfter(s1.tokens.access_token);
    out({
        step: "revoke-access",
        revoke_status: r.status,
        revoke_call_ms: Date.now() - t_a,
        access_dead_after_ms: d1.ms,
        polls: d1.polls,
        timed_out: d1.timedOut ?? false,
        // RFC 7009 2.1: revoking an access token MAY revoke the grant's
        // refresh token too - this deployment does, so check it.
        // `active`, not "dead": introspection reports liveness. Naming this
        // backwards once made a correct grant-wide revocation look like a
        // defect, so the field says exactly what the server said.
        refresh_active_after: (await introspect(s1.tokens.refresh_token)).active,
        login_session_still_live: (await probe(s1.auth)).live,
        feed_after: await feed({}),
    });

    await pause(Number(process.env.BROAUTH_DRILL_PACE_MS ?? 3000));
    const s2 = await newSession();
    const r2 = await revoke(s2.tokens.refresh_token, s2.client);
    const d2 = await tokenDeadAfter(s2.tokens.refresh_token);
    out({
        step: "revoke-refresh",
        revoke_status: r2.status,
        refresh_dead_after_ms: d2.ms,
        polls: d2.polls,
        timed_out: d2.timedOut ?? false,
        // RFC 7009 2.1 SHOULD: the access token of the same grant dies too.
        access_active_after: (await introspect(s2.tokens.access_token)).active,
        feed_after: await feed({}),
    });

    await pause(Number(process.env.BROAUTH_DRILL_PACE_MS ?? 3000));
    const s3 = await newSession();
    const lo = await s3.auth.fetch("/v1/logout-all", { method: "POST" });
    const d3 = await tokenDeadAfter(s3.tokens.access_token);
    out({
        step: "logout-all",
        status: lo.status,
        access_dead_after_ms: d3.ms,
        refresh_active_after: (await introspect(s3.tokens.refresh_token)).active,
        login_session_live: (await probe(s3.auth)).live,
        polls: d3.polls,
        timed_out: d3.timedOut ?? false,
        feed_after: await feed({}),
    });

    // RFC 7009 §2.2: an unknown token is still 200 ...
    const unknown = await revoke("00000000-0000-4000-8000-000000000000", s1.client);
    out({ step: "revoke-unknown-token", status: unknown.status });
    // ... and so is revoking one that is already dead.
    const again = await revoke(s1.tokens.access_token, s1.client);
    out({ step: "revoke-already-revoked", status: again.status });
    // RFC 7009 §2.1: a token issued to ANOTHER client must not be revocable.
    const foreign = await revoke(s2.tokens.access_token, s1.client);
    out({ step: "revoke-another-clients-token", status: foreign.status, body: foreign.body });
} else {
    out({ error: `unknown step ${step}` });
    process.exit(2);
}
