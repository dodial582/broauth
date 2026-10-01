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
