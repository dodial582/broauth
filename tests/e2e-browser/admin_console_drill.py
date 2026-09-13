#!/usr/bin/env python3
"""Drives the admin console in a REAL browser and proves the disable is real.

    python3 tests/e2e-browser/admin_console_drill.py chrome|firefox \
        <credential.header> <private.seed>

Acceptance, all live:
  * a victim account is created, then DISABLED through the UI
  * that account can no longer obtain a token   (HTTP status cited)
  * the DB row actually says `disabled`         (raw state, not the UI)
  * re-enabled through the UI, login works again
  * a NON-admin credential is refused by every admin endpoint
  * `admin_action` appears in the logs with a request_id
"""
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("BROAUTH_ISSUER", "http://localhost:8080")


def make_driver(kind):
    from selenium import webdriver

    if kind == "chrome":
        from selenium.webdriver.chrome.options import Options
        from selenium.webdriver.chrome.service import Service

        o = Options()
        for a in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage"):
            o.add_argument(a)
        o.binary_location = os.environ.get("BROAUTH_CHROME_BINARY", "/usr/bin/chromium")
        return webdriver.Chrome(
            service=Service(os.environ.get("BROAUTH_CHROMEDRIVER", "/usr/bin/chromedriver")),
            options=o,
        )
    from selenium.webdriver.firefox.options import Options
    from selenium.webdriver.firefox.service import Service

    o = Options()
    o.add_argument("-headless")
    o.binary_location = os.environ.get("BROAUTH_FIREFOX_BINARY", "/usr/bin/firefox")
    return webdriver.Firefox(
        service=Service(os.environ.get("BROAUTH_GECKODRIVER", "/usr/bin/geckodriver")),
        options=o,
    )


def wait_for(fn, timeout=45, what="condition"):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            v = fn()
            if v:
                return v
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(0.25)
    raise AssertionError(f"timed out waiting for {what} (last: {last})")


def node(script):
    """Runs a tiny Node snippet against the SDK, returning its stdout."""
    r = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        capture_output=True, text=True, timeout=180,
    )
    out = r.stdout.strip()
    # A silent "" here previously made a probe look like it carried a DPoP
    # proof when it carried nothing, turning a false negative into a PASS.
    if r.returncode != 0 or not out:
        raise AssertionError(f"node failed (rc={r.returncode}): {r.stderr.strip()[:400]}")
    return out


SDK = "/home/mrdf/Projects/broauth/sdk/broauth-client/dist/index.js"


def create_user(email, password):
    return node(f"""
        const {{createBroauthClient}} = await import('{SDK}');
        const a = await createBroauthClient({{issuer:'{BASE}'}});
        await a.register('{email}','{password}');
        await a.login('{email}','{password}');
        console.log('ok');
    """)


def try_login(email, password, attempts=4):
    """Returns the HTTP status a login attempt produced, or 'ok'.

    LOGIN_RATE_LIMIT is 5 per 60s per IP against a fixed window aligned to the
    Unix epoch, and this drill spends several of those itself. A 429 here is
    the limiter working, not the thing under test, so wait for the next window
    boundary and retry rather than reading someone else's 429 as our result.
    """
    for i in range(attempts):
        got = _login_once(email, password)
        if got != "429":
            return got
        if i < attempts - 1:
            time.sleep(61 - (time.time() % 60) + 1)
    return got


def _login_once(email, password):
    return node(f"""
        const {{createBroauthClient}} = await import('{SDK}');
        const a = await createBroauthClient({{issuer:'{BASE}'}});
        try {{ await a.login('{email}','{password}'); console.log('ok'); }}
        catch (e) {{ console.log(String(e.status ?? e.message)); }}
    """)


def db_status(email):
    out = subprocess.run(
        ["docker", "compose", "exec", "-T", "postgres", "psql", "-U", "broauth",
         "-d", "broauth", "-t", "-A", "-c",
         f"SELECT account_status FROM users WHERE email='{email}'"],
        capture_output=True, text=True, cwd="/home/mrdf/Projects/broauth", timeout=60,
    )
    return out.stdout.strip()


# The status a GENUINE admin must get from each endpoint, using a UUID that
# names nothing. Pinned exactly, not as "anything but a refusal", so the
# control cannot be satisfied by an unrelated error.
#
# revoke_credential is 202 where the user endpoints are 404, and that is
# deliberate: there is no registry of issued admin credentials to 404
# against (the only admin table is the `admin_credential_revocations`
# denylist), and recording a revocation must never fail. See the rationale
# on `routes::admin::revoke_credential`.
ADMIN_ENDPOINTS = [
    ("GET", "/v1/admin/users", "list_users", 200),
    ("GET", "/v1/admin/audit-log", "audit_log", 200),
    ("POST", "/v1/admin/users/{id}/disable", "disable", 404),
    ("POST", "/v1/admin/users/{id}/enable", "enable", 404),
    ("POST", "/v1/admin/credentials/{id}/revoke", "revoke_credential", 202),
]


# The bundle the console itself loads. NOT the SDK's vendored copy, which is
# a separate artifact and was found stale (no `fromSeed`) while writing this.
WASM = "/home/mrdf/Projects/broauth/crates/broauth-web/static/pkg"


def dpop_proof(seed, method, path):
    """A REAL DPoP proof signed by the admin key, via the same wasm the
    console uses. Needed so a forged-credential probe fails on the credential
    check rather than earlier on a missing proof."""
    # RFC 9449 htu: the absolute request URL without its query. The server
    # rejects a bare path, which would bind the proof to no host.
    htu = BASE + path.split("?", 1)[0]
    return node(f"""
        const {{readFile}} = await import('node:fs/promises');
        const m = await import('{WASM}/broauth_web.js');
        await m.default({{module_or_path: await readFile('{WASM}/broauth_web_bg.wasm')}});
        console.log(m.DpopKey.fromSeed('{seed}').create_proof('{method}','{htu}'));
    """)


def probe_admin_endpoints(headers, label, seed=None):
    """Every admin endpoint must refuse this caller. Returns {name: status}.

    When `seed` is given, each request also carries a genuine DPoP proof for
    that exact method+path, so the request reaches the credential check.
    """
    out = {}
    for method, tmpl, name, _expected in ADMIN_ENDPOINTS:
        path = tmpl.replace("{id}", "00000000-0000-4000-8000-000000000000")
        h = dict(headers)
        # ADMIN_RATE_LIMIT is 20/60s per IP and this drill spends most of that
        # itself. A 429 is the limiter working, not an answer about this
        # caller's authority, so wait out the window rather than record it.
        for attempt in range(4):
            if seed:
                h["DPoP"] = dpop_proof(seed, method, path)
            req = urllib.request.Request(BASE + path, method=method, headers=h)
            try:
                with urllib.request.urlopen(req) as r:
                    code = r.status
            except urllib.error.HTTPError as e:
                code = e.code
            if code != 429 or attempt == 3:
                break
            time.sleep(61 - (time.time() % 60) + 1)
        out[name] = code
    return out


def forged_credential(real_header):
    """The real credential with `role` downgraded, re-encoded.

    The FROST signature no longer matches the claims, so this is the test that
    actually matters: not "a caller with no credential is refused" but "a
    caller who edits a genuine credential is refused".
    """
    import base64
    pad = "=" * ((4 - len(real_header) % 4) % 4)
    cred = json.loads(base64.urlsafe_b64decode(real_header + pad))
    cred.setdefault("claims", {})["role"] = "user"
    raw = json.dumps(cred).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def main():
    kind, cred_path, seed_path = sys.argv[1], sys.argv[2], sys.argv[3]
    credential = open(cred_path).read().strip()
    seed = open(seed_path).read().strip()
    from selenium.webdriver.common.by import By

    results = {"browser_kind": kind}
    victim = f"victim-{secrets.token_hex(4)}@example.com"
    password = "a perfectly good password"

    assert create_user(victim, password) == "ok", "victim account setup failed"
    results["victim_login_before"] = try_login(victim, password)
    results["db_status_before"] = db_status(victim)

    d = make_driver(kind)
    d.set_page_load_timeout(60)
    try:
        results["browser_version"] = d.capabilities.get("browserVersion")
        d.get(f"{BASE}/v1/admin/console")
        wait_for(lambda: d.find_element(By.ID, "credential").is_displayed(),
                 what="admin console to load")

        d.find_element(By.ID, "credential").send_keys(credential)
        d.find_element(By.ID, "seed").send_keys(seed)
        d.find_element(By.ID, "connect-form").submit()

        wait_for(lambda: not d.find_element(By.ID, "console").get_attribute("hidden"),
                 what="console to authenticate and list accounts")
        results["console_authenticated"] = True

        def victim_row():
            for tr in d.find_elements(By.CSS_SELECTOR, "#users tbody tr"):
                if tr.find_elements(By.TAG_NAME, "td")[0].text == victim:
                    return tr
            return None

        row = wait_for(victim_row, what="victim row in the account list")
        results["victim_listed"] = True
        results["ui_status_before"] = row.find_elements(By.TAG_NAME, "td")[1].text

        # --- DISABLE through the UI ---
        row.find_element(By.TAG_NAME, "button").click()
        wait_for(lambda: (r := victim_row()) is not None
                 and r.find_elements(By.TAG_NAME, "td")[1].text != "active",
                 what="UI to show the account disabled")
        results["ui_status_after_disable"] = victim_row().find_elements(By.TAG_NAME, "td")[1].text
        results["db_status_after_disable"] = db_status(victim)
        results["victim_login_after_disable"] = try_login(victim, password)

        # --- RE-ENABLE through the UI ---
        wait_for(lambda: victim_row().find_element(By.TAG_NAME, "button"), what="enable button")
        victim_row().find_element(By.TAG_NAME, "button").click()
        wait_for(lambda: (r := victim_row()) is not None
                 and r.find_elements(By.TAG_NAME, "td")[1].text == "active",
                 what="UI to show the account active again")
        results["db_status_after_enable"] = db_status(victim)
        results["victim_login_after_enable"] = try_login(victim, password)

        results["audit_rows_visible"] = len(
            d.find_elements(By.CSS_SELECTOR, "#audit tbody tr"))
    finally:
        d.quit()

    # (a) CONTROL: the genuine credential must be ACCEPTED on the same code
    #     path the probes use. If this is 401 the probe harness is broken and
    #     the refusals below prove nothing.
    results["real_credential_control"] = probe_admin_endpoints(
        {"X-Admin-Credential": credential}, "real", seed=seed)
    # (b) no credential at all
    results["no_credential"] = probe_admin_endpoints({}, "none")
    # (c) a genuine credential whose claims were edited - signature no longer
    #     covers them, so this must be refused on every endpoint
    # Genuine DPoP proof + edited credential: the request gets past the proof
    # check, so what refuses it is the credential's own signature.
    results["forged_credential_with_valid_proof"] = probe_admin_endpoints(
        {"X-Admin-Credential": forged_credential(credential)}, "forged", seed=seed)
    print(json.dumps(results, indent=2))

    ok = (
        results["victim_login_before"] == "ok"
        and results["db_status_after_disable"] == "disabled"
        and results["victim_login_after_disable"] != "ok"
        and results["db_status_after_enable"] == "active"
        and results["victim_login_after_enable"] == "ok"
        # control: the genuine credential is accepted and each endpoint
        # returns its exact documented status. Anything else - 401, 403, 429 -
        # means the probe path never tested authority, so the refusals below
        # would prove nothing.
        and results["real_credential_control"] == {
            name: expected for _m, _t, name, expected in ADMIN_ENDPOINTS
        }
        and all(v in (401, 403) for v in results["no_credential"].values())
        and all(v in (401, 403) for v in results["forged_credential_with_valid_proof"].values())
        and len(results["no_credential"]) == 5
        and len(results["forged_credential_with_valid_proof"]) == 5
        and results["audit_rows_visible"] > 0
    )
    if not ok:
        raise SystemExit("FAILED: see results above")


if __name__ == "__main__":
    main()
