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
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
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
                text = f"{e.get('source')}: {e.get('text')}"
                if e.get("source") == "security" or "Content Security Policy" in (e.get("text") or ""):
                    self.signals["csp"].append(text)
                elif e.get("level") in ("error",):
                    self.signals["console_errors"].append(text)
                else:
                    self.signals["console_other"].append(text)
            elif method == "Network.loadingFailed":
                self.signals["failed_requests"].append(
                    {"error": params.get("errorText"), "type": params.get("type"), "canceled": params.get("canceled")}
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
  const redirectUri = location.origin + '/cb-' + rnd(6);
  const reg = await (await fetch('/v1/oidc/register', {method:'POST',
    headers:{'content-type':'application/json'},
    body: JSON.stringify({client_name:'browser-drill', redirect_uris:[redirectUri]})})).json();
  const verifier = rnd(48);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  const challenge = b64(digest);
  const state = rnd(12);
  const q = 'response_type=code&client_id=' + encodeURIComponent(reg.client_id) +
    '&redirect_uri=' + encodeURIComponent(redirectUri) + '&scope=openid&state=' + state +
    '&nonce=' + rnd(12) + '&code_challenge=' + challenge + '&code_challenge_method=S256';
  const {key, token} = window.__drill;
  await fetch('/v1/oidc/authorize/complete?' + q, {method:'POST', redirect:'manual',
    headers:{Authorization:'DPoP ' + token,
      DPoP: key.create_proof_with_ath('POST', location.origin + '/v1/oidc/authorize/complete', token)}});
  const red = await fetch('/v1/oidc/authorize?' + q, {redirect:'manual'});
  // The browser follows the redirect itself; read the code from the final URL
  // when it is same-origin, otherwise from the Location header.
  let code = null;
  try { code = new URL(red.url).searchParams.get('code'); } catch (e) {}
  if (!code) { const loc = red.headers.get('location'); if (loc) code = new URL(loc, location.origin).searchParams.get('code'); }
  if (!code) return {error: 'no authorization code', status: red.status};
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
  return {attempt_statuses: statuses};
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

            # Recovery, then lockout: recovery needs a live session, lockout
            # ends with the account locked, so it goes last.
            before = {"feed": feed(),
                      "browser_sessions": db("SELECT count(*) FROM browser_sessions")}
            rec = await page_eval(RECOVERY_JS, timeout=180)
            after = {"feed": feed(),
                     "browser_sessions": db("SELECT count(*) FROM browser_sessions")}
            out.append({"step": "recovery", "http": rec, "before": before, "after": after, **b.take()})

            gap = int(os.environ.get("BROAUTH_LOCKOUT_GAP_MS", "13000"))
            before = {"feed": feed(), "locked_until": db(
                "SELECT locked_until IS NOT NULL FROM users ORDER BY created_at DESC LIMIT 1")}
            lk = await page_eval(LOCKOUT_JS % (gap, ), timeout=300)
            after = {"feed": feed(), "locked_until": db(
                "SELECT locked_until IS NOT NULL FROM users ORDER BY created_at DESC LIMIT 1")}
            out.append({"step": "lockout", "http": lk, "before": before, "after": after, **b.take()})

            # admin disable / re-enable need an admin credential; restore is
            # performed by scripts/revocation-restore-drill.sh, not here.
            for skipped, why in (
                ("admin-disable", "needs an admin credential (docker compose --profile admin run admin-setup); not minted by this drill"),
                ("admin-re-enable", "same as admin-disable"),
                ("restore", "performed by scripts/revocation-restore-drill.sh, which owns the pg_dump/restore and the 409 cases"),
            ):
                out.append({"step": skipped, "not_covered": why})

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
