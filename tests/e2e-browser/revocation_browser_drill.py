#!/usr/bin/env python3
"""Drive the revocation paths through a REAL browser and report what the
browser itself saw: every console error, failed request and CSP violation -
including on paths that pass.

    BROAUTH_ISSUER=http://localhost:18093 \
      python3 tests/e2e-browser/revocation_browser_drill.py

Why a browser at all, when scripts/revocation-flows.mjs already drives these
endpoints over HTTP: the login page is WebAssembly under a Content-Security-
Policy. An HTTP client cannot see a CSP violation, a blocked subresource or a
page JavaScript error - and those make a correct server look broken to a user.

Why raw Chrome DevTools Protocol rather than WebDriver or Playwright: on this
machine chromedriver is 150 while Chrome is 154 (session not created), and the
installed Playwright python package has no Node driver. CDP needs neither: it
talks to the browser Chrome already ships. Signals come from
Runtime.consoleAPICalled, Runtime.exceptionThrown, Log.entryAdded (where CSP
violations arrive) and Network.loadingFailed - captured, not inferred.
"""
import asyncio
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid

import websockets

BASE = os.environ.get("BROAUTH_ISSUER", "http://localhost:8080")
CHROME = os.environ.get("BROAUTH_CHROME_BIN") or shutil.which("google-chrome") or shutil.which("chromium")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_chrome(port, profile):
    args = [
        CHROME,
        "--headless=new",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--disable-gpu",
        f"--remote-debugging-port={port}",
        f"--user-data-dir={profile}",
        "about:blank",
    ]
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1) as r:
                return proc, json.load(r)["webSocketDebuggerUrl"]
        except Exception:
            time.sleep(0.2)
    proc.kill()
    raise SystemExit("chrome did not expose a DevTools endpoint")


class Session:
    """One CDP connection, with the browser's own signals collected as they
    arrive rather than polled afterwards."""

    def __init__(self, ws):
        self.ws = ws
        self.n = 0
        self.pending = {}
        self.signals = {"console_errors": [], "console_other": [], "csp": [], "failed_requests": []}
        # requestId -> url, so a failed request can say WHICH request failed.
        # Without it the report said only `net::ERR_ABORTED`, which is not
        # something anyone can act on.
        self.urls = {}

    async def pump(self):
        async for raw in self.ws:
            msg = json.loads(raw)
            if "id" in msg and msg["id"] in self.pending:
                self.pending.pop(msg["id"]).set_result(msg)
                continue
            method, params = msg.get("method"), msg.get("params", {})
            if method == "Runtime.consoleAPICalled":
                text = " ".join(str(a.get("value", a.get("description", ""))) for a in params.get("args", []))
                target = self.signals["console_errors"] if params.get("type") in ("error", "assert") else self.signals["console_other"]
                target.append(text)
            elif method == "Runtime.exceptionThrown":
                self.signals["console_errors"].append(
                    params.get("exceptionDetails", {}).get("text", "exception")
                    + " "
                    + str(params.get("exceptionDetails", {}).get("exception", {}).get("description", ""))[:300]
                )
            elif method == "Log.entryAdded":
                e = params.get("entry", {})
                # The URL matters as much as the text: "401 (Unauthorized)"
                # on its own cannot be told apart from a real regression.
                text = f"{e.get('source')}: {e.get('text')}"
                if e.get("url"):
                    text += f" [{e['url']}]"
                if e.get("source") == "security" or "Content Security Policy" in (e.get("text") or ""):
                    self.signals["csp"].append(text)
                elif e.get("level") in ("error",):
                    self.signals["console_errors"].append(text)
                else:
                    self.signals["console_other"].append(text)
            elif method == "Network.requestWillBeSent":
                self.urls[params.get("requestId")] = (params.get("request") or {}).get("url")
            elif method == "Network.loadingFailed":
                self.signals["failed_requests"].append(
                    {
                        "error": params.get("errorText"),
                        "type": params.get("type"),
                        "canceled": params.get("canceled"),
                        "url": self.urls.get(params.get("requestId")),
                    }
                )

    async def call(self, method, params=None, timeout=60):
        self.n += 1
        fut = asyncio.get_running_loop().create_future()
        self.pending[self.n] = fut
        await self.ws.send(json.dumps({"id": self.n, "method": method, "params": params or {}}))
        return await asyncio.wait_for(fut, timeout)

    async def eval(self, expression, timeout=60):
        r = await self.call(
            "Runtime.evaluate",
            {"expression": expression, "awaitPromise": True, "returnByValue": True},
            timeout,
        )
        res = r.get("result", {}).get("result", {})
        if "exceptionDetails" in r.get("result", {}):
            return {"error": r["result"]["exceptionDetails"].get("text", "evaluate failed")}
        return res.get("value")

    def take(self):
        out = {k: list(v) for k, v in self.signals.items()}
        for v in self.signals.values():
            v.clear()
        return out


PSQL = os.environ.get("BROAUTH_DRILL_PSQL", "")
FEED_TOKEN = os.environ.get("BROAUTH_FEED_TOKEN", "")


def db(query):
    """One row, via whatever psql command the caller configured. Without
    BROAUTH_DRILL_PSQL this returns None and the report says so, rather than
    quietly omitting the database side of each path."""
    if not PSQL:
        return None
    try:
        r = subprocess.run(PSQL.split() + [query], capture_output=True, text=True, timeout=60)
        return r.stdout.strip() if r.returncode == 0 else f"<psql exit {r.returncode}: {r.stderr.strip()[:200]}>"
    except Exception as e:
        return f"<psql failed: {e}>"


def feed(since=0, generation=None):
    """The feed as a CONSUMER sees it - read from python, not the page: the
    feed is for resource servers, which are not browsers."""
    url = f"{BASE}/v1/oidc/revocations?since={since}"
    if generation:
        url += f"&generation={generation}"
    req = urllib.request.Request(url)
    if FEED_TOKEN:
        req.add_header("authorization", f"Bearer {FEED_TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return {"status": r.status, "body": json.loads(r.read().decode())}
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        try:
            body = json.loads(body)
        except Exception:
            pass
        return {"status": e.code, "body": body}
    except Exception as e:
        return {"status": -1, "body": str(e)}


LOGIN_JS = """
(async () => {
  const base = location.pathname.replace(/[^/]*$/, '');
  const mod = await import(base + 'pkg/broauth_web.js');
  await mod.default(base + 'pkg/broauth_web_bg.wasm');
  const email = 'browser-%s@example.com';
  const password = 'a perfectly good drill password';
  const rs = mod.register_start(password);
  const r1 = await (await fetch('/v1/auth/register/start', {method:'POST',
    headers:{'content-type':'application/json'},
    body: JSON.stringify({email, opaque_message1: rs.message1})})).json();
  const rf = rs.finish(password, r1.opaque_message2);
  const r2 = await fetch('/v1/auth/register/finish', {method:'POST',
    headers:{'content-type':'application/json'},
    body: JSON.stringify({registration_id: r1.registration_id, opaque_message3: rf.message3,
      device_pk: mod.generate_device_public_key(), claims:{role:'user'}})});
  const ls = mod.login_start(password);
  const s1 = await (await fetch('/v1/auth/login/start', {method:'POST',
    headers:{'content-type':'application/json'},
    body: JSON.stringify({email, opaque_message1: ls.message1})})).json();
  const lf = ls.finish(password, s1.opaque_message2);
  const key = new mod.DpopKey();
  const s2 = await (await fetch('/v1/auth/login/finish', {method:'POST',
    headers:{'content-type':'application/json',
             'DPoP': key.create_proof('POST', location.origin + '/v1/auth/login/finish')},
    body: JSON.stringify({login_id: s1.login_id, opaque_message3: lf.message3})})).json();
  window.__mod = mod;
  window.__drill = {key, token: s2.session_id, email};
  return {register_finish: r2.status, logged_in: Boolean(s2.session_id)};
})()
"""

CALL_JS = """
(async () => {
  const {key, token} = window.__drill;
  const r = await fetch('%s', {method: '%s', headers: {Authorization: 'DPoP ' + token,
    DPoP: key.create_proof_with_ath('%s', location.origin + '%s', token)}});
  return {status: r.status};
})()
"""


# A second account used as the "donor" for lockout: OPAQUE rejects a wrong
# password in the CLIENT, so the only way to make the SERVER count a failed
# login is a well-formed message3 that belongs to a different envelope.
GRANT_JS = """
(async () => {
  const mod = window.__mod;
  const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b)))
      .replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
  const rnd = (n) => { const a = new Uint8Array(n); crypto.getRandomValues(a); return b64(a); };
  // Same-origin AND a path the issuer actually serves: a browser fetch with
  // redirect:'manual' yields an OPAQUE response (status 0, empty url, no
  // headers), so the authorization code cannot be read from a Location
  // header the way a non-browser client reads it. Letting the browser follow
  // the redirect to a same-origin path works instead - the final response's
  // .url carries ?code=..., even though that path itself 404s.
  // A path the issuer really serves, made unique by a query parameter.
  //
  // Three constraints meet here. (1) A browser cannot read an opaque
  // redirect, so the callback has to be same-origin and the redirect has to
  // be followed. (2) Any same-origin path the issuer does NOT serve ends the
  // chain in a 404, which is exactly the cosmetic console noise the favicon
  // fix was about. (3) The issuer refuses a redirect_uri already registered
  // to another client, and that check is against the database, so a FIXED
  // uri can only ever be registered once per deployment - the second drill
  // run against the same database fails. A unique query on a served path
  // satisfies all three: authorize.rs builds the redirect with
  // `Url::parse` + `query_pairs_mut`, which appends `code` correctly to a
  // redirect_uri that already has a query.
  const redirectUri = location.origin + '/v1/oidc/login/?rp=' + rnd(6);
  // One relying party PER GRANT, each with its own redirect_uri - which the
  // unique `?rp=` above makes possible. Sharing one client across grants was
  // tried and does not work: the second authorization answered 401 at
  // `GET /v1/oidc/authorize` even though `authorize/complete` had just
  // returned 303 (confirmed in the coordinator's own request log), so each
  // grant gets its own client exactly as a separate relying party would.
  const regR = await fetch('/v1/oidc/register', {method:'POST',
    headers:{'content-type':'application/json'},
    body: JSON.stringify({client_name:'browser-drill', redirect_uris:[redirectUri]})});
  const reg = await regR.json().catch(() => ({}));
  // Without this, a refused registration surfaced as a bare 404 from
  // authorize/complete (client_id=undefined is simply an unknown client) and
  // looked like a routing bug in the issuer.
  if (!reg.client_id) {
    return {error: 'client registration refused', register_status: regR.status,
            body: JSON.stringify(reg).slice(0, 300)};
  }
  const verifier = rnd(48);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  const challenge = b64(digest);
  const state = rnd(12);
  const q = 'response_type=code&client_id=' + encodeURIComponent(reg.client_id) +
    '&redirect_uri=' + encodeURIComponent(redirectUri) + '&scope=openid&state=' + state +
    '&nonce=' + rnd(12) + '&code_challenge=' + challenge + '&code_challenge_method=S256';
  const {key, token} = window.__drill;
  const comp = await fetch('/v1/oidc/authorize/complete?' + q, {method:'POST',
    headers:{Authorization:'DPoP ' + token,
      DPoP: key.create_proof_with_ath('POST', location.origin + '/v1/oidc/authorize/complete', token)}});
  // `comp.status` is NOT the issuer's status. The issuer answers 303; the
  // browser follows it to /v1/oidc/authorize, which 303s again to
  // redirectUri - a path nothing serves - so the final response is a 404 and
  // that is what `comp.status` reports. The cookie was still set and
  // `comp.url` already carries ?code=. Judging this by `comp.ok` reported a
  // false failure and silently skipped the entire RFC 7009 section; the
  // server log showed 303 for the same request. Verified against it.
  let code = null;
  try { code = new URL(comp.url).searchParams.get('code'); } catch (e) {}
  let red = null;
  if (!code) {
    red = await fetch('/v1/oidc/authorize?' + q);
    try { code = new URL(red.url).searchParams.get('code'); } catch (e) {}
  }
  if (!code) {
    return {error: 'no authorization code',
            complete_status: comp.status, complete_url: comp.url,
            authorize_status: red && red.status, authorize_url: red && red.url};
  }
  const tokenKey = new mod.DpopKey();
  const tr = await fetch('/v1/oidc/token', {method:'POST',
    headers:{'content-type':'application/x-www-form-urlencoded',
             DPoP: tokenKey.create_proof('POST', location.origin + '/v1/oidc/token')},
    body: new URLSearchParams({grant_type:'authorization_code', code, redirect_uri:redirectUri,
      client_id: reg.client_id, code_verifier: verifier})});
  const tokens = await tr.json();
  window.__grant = {client_id: reg.client_id, access: tokens.access_token, refresh: tokens.refresh_token};
  return {token_status: tr.status, client_id: reg.client_id,
          access: tokens.access_token, refresh: tokens.refresh_token};
})()
"""

REVOKE_JS = """
(async () => {
  const g = window.__grant;
  const r = await fetch('/v1/oidc/revoke', {method:'POST',
    headers:{'content-type':'application/x-www-form-urlencoded'},
    body: new URLSearchParams({token: g.%s, client_id: g.client_id})});
  return {status: r.status, body: (await r.text()).slice(0,200)};
})()
"""

LOCKOUT_JS = """
(async () => {
  const mod = window.__mod;
  const pw = 'a perfectly good drill password';
  const donor = 'donor-' + Math.random().toString(16).slice(2,10) + '@example.com';
  const drs = mod.register_start(pw);
  const dr1 = await (await fetch('/v1/auth/register/start', {method:'POST',
    headers:{'content-type':'application/json'},
    body: JSON.stringify({email: donor, opaque_message1: drs.message1})})).json();
  const drf = drs.finish(pw, dr1.opaque_message2);
  await fetch('/v1/auth/register/finish', {method:'POST', headers:{'content-type':'application/json'},
    body: JSON.stringify({registration_id: dr1.registration_id, opaque_message3: drf.message3,
      device_pk: mod.generate_device_public_key(), claims:{role:'user'}})});
  const dls = mod.login_start(pw);
  const ds1 = await (await fetch('/v1/auth/login/start', {method:'POST',
    headers:{'content-type':'application/json'},
    body: JSON.stringify({email: donor, opaque_message1: dls.message1})})).json();
  const donorMsg3 = dls.finish(pw, ds1.opaque_message2).message3;
  const statuses = [];
  for (let i = 0; i < 6; i++) {
    if (i) await new Promise(r => setTimeout(r, %d));
    const ls = mod.login_start(pw);
    const s1r = await fetch('/v1/auth/login/start', {method:'POST',
      headers:{'content-type':'application/json'},
      body: JSON.stringify({email: window.__drill.email, opaque_message1: ls.message1})});
    if (!s1r.ok) { statuses.push(s1r.status); continue; }
    const s1 = await s1r.json();
    const k = new mod.DpopKey();
    const fin = await fetch('/v1/auth/login/finish', {method:'POST',
      headers:{'content-type':'application/json',
               DPoP: k.create_proof('POST', location.origin + '/v1/auth/login/finish')},
      body: JSON.stringify({login_id: s1.login_id, opaque_message3: donorMsg3})});
    statuses.push(fin.status);
  }
  return {attempt_statuses: statuses, target: window.__drill.email, donor};
})()
"""

RECOVERY_JS = """
(async () => {
  const mod = window.__mod;
  const {key, token, email} = window.__drill;
  const reg = await fetch('/v1/auth/recovery/register', {method:'POST',
    headers:{Authorization:'DPoP ' + token,
      DPoP: key.create_proof_with_ath('POST', location.origin + '/v1/auth/recovery/register', token)}});
  if (!reg.ok) return {register_status: reg.status, body: (await reg.text()).slice(0,200)};
  const {recovery_secret} = await reg.json();
  const red = await fetch('/v1/auth/recovery/redeem', {method:'POST',
    headers:{'content-type':'application/json'},
    body: JSON.stringify({email, recovery_secret, device_pk: mod.generate_device_public_key(),
      claims:{role:'user'}})});
  return {register_status: reg.status, redeem_status: red.status,
          body: (await red.text()).slice(0,120)};
})()
"""


ADMIN_CREDENTIAL = os.environ.get("BROAUTH_ADMIN_CREDENTIAL", "")
ADMIN_SEED = os.environ.get("BROAUTH_ADMIN_SEED", "")

# Run on the ADMIN CONSOLE page, not the login page: that page is the reason
# the console exists, it is served from a different path than the static
# directory it loads its wasm from, and it carries the same CSP. Loading it
# for real is the only way to see a violation it would cause.
#
# These calls are made with `fetch` from the page rather than by clicking the
# console's own form, because a DOM-driven test asserts the markup, not the
# protocol - and the markup is the part most likely to be restyled. What is
# genuinely exercised here either way: the page loads under CSP, the wasm
# compiles in that document, and `DpopKey.from_seed` reproduces the key the
# credential is bound to.
ADMIN_INIT_JS = """
(async () => {
  const mod = await import('/v1/oidc/login/pkg/broauth_web.js');
  await mod.default('/v1/oidc/login/pkg/broauth_web_bg.wasm');
  // `fromSeed`, not `from_seed`: broauth-web renames it with
  // #[wasm_bindgen(js_name = fromSeed)], and the Rust name does not exist in
  // the generated bindings at all.
  const key = mod.DpopKey.fromSeed(__SEED__);
  window.__admin = {mod, key, cred: __CRED__};
  const r = await fetch('/v1/admin/users', {headers: {
    'X-Admin-Credential': window.__admin.cred,
    DPoP: key.create_proof('GET', location.origin + '/v1/admin/users')}});
  if (!r.ok) return {error: 'list_users', status: r.status, body: (await r.text()).slice(0, 300)};
  const users = await r.json();
  const hit = users.find(u => u.email === __EMAIL__);
  return {status: r.status, user: hit || null, count: users.length};
})()
"""

ADMIN_CALL_JS = """
(async () => {
  const {key, cred} = window.__admin;
  const path = '__PATH__';
  const r = await fetch(path, {method: 'POST', headers: {
    'X-Admin-Credential': cred,
    DPoP: key.create_proof('POST', location.origin + path)}});
  return {status: r.status, body: (await r.text()).slice(0, 300)};
})()
"""

# Logging the SAME account in again, which is what proves a re-enable
# actually restored service. A fresh registration would prove nothing: the
# question is whether the disabled-then-enabled account can authenticate,
# not whether some new account can.
RELOGIN_JS = """
(async () => {
  const mod = window.__mod;
  const email = window.__drill.email;
  const password = 'a perfectly good drill password';
  const ls = mod.login_start(password);
  const s1 = await (await fetch('/v1/auth/login/start', {method:'POST',
    headers:{'content-type':'application/json'},
    body: JSON.stringify({email, opaque_message1: ls.message1})})).json();
  if (!s1.login_id) return {error: 'login/start refused', body: JSON.stringify(s1).slice(0,200)};
  const lf = ls.finish(password, s1.opaque_message2);
  const key = new mod.DpopKey();
  const r = await fetch('/v1/auth/login/finish', {method:'POST',
    headers:{'content-type':'application/json',
             'DPoP': key.create_proof('POST', location.origin + '/v1/auth/login/finish')},
    body: JSON.stringify({login_id: s1.login_id, opaque_message3: lf.message3})});
  const s2 = await r.json();
  if (s2.session_id) window.__drill = {key, token: s2.session_id, email};
  return {status: r.status, logged_in: Boolean(s2.session_id)};
})()
"""


def issuer_csp():
    """The exact `content-security-policy` the issuer sends with its login
    page. Read at run time, never hardcoded: the point of the check below is
    to notice if this policy ever loosens."""
    try:
        with urllib.request.urlopen(f"{BASE}/v1/oidc/login/", timeout=15) as r:
            return r.headers.get("content-security-policy")
    except Exception as e:
        return f"<unavailable: {e}>"


class _Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass


def start_csp_probe(csp):
    """Two origins on loopback, so the browser can enforce the policy for real.

    Why this is needed at all: everything else in this drill runs through CDP
    `Runtime.evaluate`, which is NOT subject to CSP - so it can prove the
    pages' own subresources and WebAssembly load under the policy, but never
    that the policy BLOCKS anything. That has to be a real navigation.

    Why the off-origin host is a second loopback PORT rather than a public
    name: a request to a name that does not resolve fails for DNS reasons and
    proves nothing. A second port is a genuinely different origin, is
    genuinely reachable, and records whether it was hit - so "zero requests
    arrived" is unambiguous evidence that CSP stopped the request before the
    network, not that the network failed.

    What this does NOT claim: the page is served by this drill, not by the
    issuer. It carries the issuer's exact policy string, so what is verified
    is that THAT POLICY blocks an inline script and an off-origin subresource
    when Chrome enforces it. That the issuer actually sends the header on its
    own HTML is asserted separately, by `security_headers_tests.rs`.
    """
    hits = []

    class Off(_Quiet):
        def do_GET(self):
            hits.append(self.path)
            body = b"window.__offOriginRan = true;"
            self.send_response(200)
            self.send_header("content-type", "application/javascript")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    off = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Off)
    off_port = off.server_address[1]
    threading.Thread(target=off.serve_forever, daemon=True).start()

    html = (
        "<!doctype html><html><head><meta charset=utf-8><title>CSP probe</title>"
        "</head><body><p>probe</p>"
        "<script>window.__inlineRan = true;</script>"
        f'<script src="http://127.0.0.1:{off_port}/x.js"></script>'
        f'<img src="http://127.0.0.1:{off_port}/p.png" alt="">'
        "</body></html>"
    ).encode()

    class Page(_Quiet):
        def do_GET(self):
            self.send_response(200)
            self.send_header("content-type", "text/html; charset=utf-8")
            if csp:
                self.send_header("content-security-policy", csp)
            self.send_header("content-length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

    page = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=page.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{page.server_address[1]}/probe.html"
    return url, hits, (page, off)


async def main():
    if not CHROME:
        print(json.dumps({"error": "no Chrome binary found"}))
        return 1
    port = free_port()
    profile = tempfile.mkdtemp(prefix="broauth-cdp-")
    proc, ws_url = start_chrome(port, profile)
    out = []
    try:
        async with websockets.connect(ws_url, max_size=20 * 1024 * 1024) as browser_ws:
            b = Session(browser_ws)
            pump = asyncio.create_task(b.pump())
            target = await b.call("Target.createTarget", {"url": "about:blank"})
            tid = target["result"]["targetId"]
            attached = await b.call("Target.attachToTarget", {"targetId": tid, "flatten": True})
            sid = attached["result"]["sessionId"]

            # A flat session: send with sessionId so events come back to us.
            async def send(method, params=None, timeout=60):
                b.n += 1
                fut = asyncio.get_running_loop().create_future()
                b.pending[b.n] = fut
                await browser_ws.send(
                    json.dumps({"id": b.n, "method": method, "params": params or {}, "sessionId": sid})
                )
                return await asyncio.wait_for(fut, timeout)

            async def page_eval(expr, timeout=120):
                r = await send(
                    "Runtime.evaluate",
                    {"expression": expr, "awaitPromise": True, "returnByValue": True},
                    timeout,
                )
                result = r.get("result", {})
                if "exceptionDetails" in result:
                    return {"error": result["exceptionDetails"].get("text"),
                            "detail": str(result["exceptionDetails"].get("exception", {}).get("description", ""))[:400]}
                return result.get("result", {}).get("value")

            for m in ("Page.enable", "Runtime.enable", "Log.enable", "Network.enable"):
                await send(m)

            login_url = os.environ.get("BROAUTH_LOGIN_PATH", "/v1/oidc/login/")
            await send("Page.navigate", {"url": f"{BASE}{login_url}"})
            await asyncio.sleep(2.5)
            title = await page_eval("document.title")
            out.append({"step": "load-login-page", "url": f"{BASE}{login_url}", "title": title, **b.take()})

            res = await page_eval(LOGIN_JS % uuid.uuid4().hex[:8])
            out.append({"step": "login", "result": res, **b.take()})

            before = await page_eval(CALL_JS % ("/v1/me", "GET", "GET", "/v1/me"))
            out.append({"step": "authenticated-call-before", "response": before, **b.take()})

            lo = await page_eval(CALL_JS % ("/v1/logout-all", "POST", "POST", "/v1/logout-all"))
            after = await page_eval(CALL_JS % ("/v1/me", "GET", "GET", "/v1/me"))
            out.append({"step": "logout-all", "logout": lo, "call_after": after, **b.take()})

            # logout-all just revoked the session every later step needs. The
            # first run of this extended drill silently skipped the whole RFC
            # 7009 section because of exactly this: `authorize/complete`
            # answered 401, no grant was minted, and the `if access` guard
            # below quietly did nothing. A dead session is not a reason to
            # report nothing.
            out.append({"step": "re-login-after-logout-all",
                        "result": await page_eval(RELOGIN_JS), **b.take()})

            # --- the remaining paths -------------------------------------
            user_row = "SELECT id FROM users WHERE email=(SELECT email FROM users ORDER BY created_at DESC LIMIT 1)"

            g = await page_eval(GRANT_JS)
            out.append({"step": "oidc-grant", "result": g, **b.take()})

            if isinstance(g, dict) and g.get("access"):
                acc, ref = g["access"], g["refresh"]
                before = {
                    "feed": feed(),
                    "session_row": db(f"SELECT revoked_at IS NOT NULL FROM sessions WHERE id='{acc}'"),
                    "refresh_row": db(f"SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE id='{ref}'"),
                }
                r = await page_eval(REVOKE_JS % "access")
                after = {
                    "feed": feed(),
                    "session_row": db(f"SELECT revoked_at IS NOT NULL FROM sessions WHERE id='{acc}'"),
                    "refresh_row": db(f"SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE id='{ref}'"),
                }
                out.append({"step": "rfc7009-revoke-access", "http": r,
                            "before": before, "after": after, **b.take()})

                g2 = await page_eval(GRANT_JS)
                if isinstance(g2, dict) and g2.get("refresh"):
                    acc2, ref2 = g2["access"], g2["refresh"]
                    before = {
                        "feed": feed(),
                        "session_row": db(f"SELECT revoked_at IS NOT NULL FROM sessions WHERE id='{acc2}'"),
                        "refresh_row": db(f"SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE id='{ref2}'"),
                    }
                    r2 = await page_eval(REVOKE_JS % "refresh")
                    after = {
                        "feed": feed(),
                        "session_row": db(f"SELECT revoked_at IS NOT NULL FROM sessions WHERE id='{acc2}'"),
                        "refresh_row": db(f"SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE id='{ref2}'"),
                    }
                    out.append({"step": "rfc7009-revoke-refresh", "http": r2,
                                "before": before, "after": after, **b.take()})
                else:
                    out.append({"step": "rfc7009-revoke-refresh", "not_reached":
                                "the second OIDC grant was not minted", "grant": g2})
            else:
                # Loudly, not by falling through an `if`.
                out.append({"step": "rfc7009-revoke-access", "not_reached":
                            "no OIDC grant was minted, so there was no token to revoke",
                            "grant": g})
                out.append({"step": "rfc7009-revoke-refresh", "not_reached":
                            "same as rfc7009-revoke-access"})

            # --- admin disable / re-enable -------------------------------
            if ADMIN_CREDENTIAL and ADMIN_SEED:
                email = await page_eval("window.__drill && window.__drill.email")
                init = await page_eval(
                    ADMIN_INIT_JS.replace("__SEED__", json.dumps(ADMIN_SEED))
                    .replace("__CRED__", json.dumps(ADMIN_CREDENTIAL))
                    .replace("__EMAIL__", json.dumps(email))
                )
                out.append({"step": "admin-connect", "result": init, **b.take()})

                uid = (init or {}).get("user", {}).get("user_id") if isinstance(init, dict) else None
                if uid:
                    status_q = f"SELECT account_status FROM users WHERE id='{uid}'"
                    before = {"feed": feed(), "account_status": db(status_q),
                              "authenticated_call": await page_eval(
                                  CALL_JS % ("/v1/me", "GET", "GET", "/v1/me"))}
                    r = await page_eval(
                        ADMIN_CALL_JS.replace("__PATH__", f"/v1/admin/users/{uid}/disable"))
                    after = {"feed": feed(), "account_status": db(status_q),
                             "authenticated_call": await page_eval(
                                 CALL_JS % ("/v1/me", "GET", "GET", "/v1/me"))}
                    out.append({"step": "admin-disable", "http": r,
                                "before": before, "after": after, **b.take()})

                    # A disabled account must not be able to log in again -
                    # otherwise "disabled" only means "logged out".
                    blocked = await page_eval(RELOGIN_JS)
                    out.append({"step": "login-while-disabled", "result": blocked,
                                "expectation": "must NOT log in", **b.take()})

                    before = {"feed": feed(), "account_status": db(status_q)}
                    r = await page_eval(
                        ADMIN_CALL_JS.replace("__PATH__", f"/v1/admin/users/{uid}/enable"))
                    relogin = await page_eval(RELOGIN_JS)
                    after = {"feed": feed(), "account_status": db(status_q),
                             "relogin": relogin,
                             "authenticated_call": await page_eval(
                                 CALL_JS % ("/v1/me", "GET", "GET", "/v1/me"))}
                    out.append({"step": "admin-re-enable", "http": r,
                                "before": before, "after": after, **b.take()})
            else:
                out.append({"step": "admin-disable", "not_covered":
                            "set BROAUTH_ADMIN_CREDENTIAL and BROAUTH_ADMIN_SEED "
                            "(docker compose --profile admin run --rm admin-setup writes both "
                            "into the coordinator secrets volume)"})
                out.append({"step": "admin-re-enable", "not_covered": "same as admin-disable"})

            # Recovery, then lockout: recovery needs a live session, lockout
            # ends with the account locked, so it goes last.
            before = {"feed": feed(),
                      "browser_sessions": db("SELECT count(*) FROM browser_sessions")}
            rec = await page_eval(RECOVERY_JS, timeout=180)
            after = {"feed": feed(),
                     "browser_sessions": db("SELECT count(*) FROM browser_sessions")}
            out.append({"step": "recovery", "http": rec, "before": before, "after": after, **b.take()})

            # Two separate pacing problems, both measured rather than guessed.
            # (1) The per-IP login bucket is 5/minute and every step above
            #     that logs in has been spending it, so the attempt loop
            #     starts by waiting one full window - otherwise the first
            #     attempts come back 429 and the drill measures the rate
            #     limiter instead of the lockout. (2) Each attempt is TWO
            #     login-tier requests (start and finish), so the gap has to
            #     be ~2x the naive 60/5 s to stay under the bucket.
            email = await page_eval("window.__drill && window.__drill.email")
            lock_q = ("SELECT locked_until IS NOT NULL FROM users WHERE email="
                      f"'{email}'")
            await asyncio.sleep(float(os.environ.get("BROAUTH_LOCKOUT_SETTLE_S", "65")))
            gap = int(os.environ.get("BROAUTH_LOCKOUT_GAP_MS", "26000"))
            before = {"feed": feed(), "locked_until": db(lock_q)}
            lk = await page_eval(LOCKOUT_JS % (gap, ), timeout=600)
            after = {"feed": feed(), "locked_until": db(lock_q)}
            out.append({"step": "lockout", "http": lk, "target_email": email,
                        "before": before, "after": after, **b.take()})

            # The admin console itself, loaded for real. Last, because this
            # navigation destroys the login page's JS context (window.__mod,
            # window.__drill) and every step above needs it.
            await send("Page.navigate", {"url": f"{BASE}/v1/admin/console"})
            await asyncio.sleep(2.5)
            out.append({"step": "load-admin-console",
                        "title": await page_eval("document.title"),
                        "form_present": await page_eval(
                            "Boolean(document.getElementById('credential') && "
                            "document.getElementById('seed'))"),
                        **b.take()})

            # The one check the rest of this drill cannot make: does the
            # policy BLOCK anything, as a browser enforces it? Everything
            # above runs through Runtime.evaluate, which CSP does not apply
            # to. A real navigation to a page carrying the issuer's own
            # policy header does apply.
            csp = issuer_csp()
            probe_url, off_hits, servers = start_csp_probe(csp)
            try:
                await send("Page.navigate", {"url": probe_url})
                await asyncio.sleep(2.5)
                inline_ran = await page_eval("Boolean(window.__inlineRan)")
                off_ran = await page_eval("Boolean(window.__offOriginRan)")
                sig = b.take()
                out.append({
                    "step": "csp-enforced",
                    "policy": csp,
                    "inline_script_ran": inline_ran,
                    "off_origin_script_ran": off_ran,
                    "off_origin_requests_received": len(off_hits),
                    "blocked_as_expected": (
                        inline_ran is False
                        and off_ran is False
                        and len(off_hits) == 0
                        and len(sig.get("csp", [])) > 0
                    ),
                    **sig,
                })
            finally:
                for srv in servers:
                    srv.shutdown()

            out.append({"step": "restore", "not_covered":
                        "performed by scripts/revocation-restore-drill.sh, which owns the "
                        "pg_dump/restore and the 409 cases - a browser cannot take a backup"})

            out.append({
                "step": "summary",
                "console_errors": sum(len(o.get("console_errors", [])) for o in out),
                "csp_violations": sum(len(o.get("csp", [])) for o in out),
                "failed_requests": sum(len(o.get("failed_requests", [])) for o in out),
            })
            pump.cancel()
    finally:
        proc.terminate()
        shutil.rmtree(profile, ignore_errors=True)
    for o in out:
        print(json.dumps(o))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
