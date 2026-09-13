#!/usr/bin/env python3
"""Real-browser evidence for BroAuth, over real TLS through the real nginx proxy.

Drives the ACTUAL served UI (/v1/oidc/login, which runs the real OPAQUE client
compiled to WASM in the browser) with a real Chrome or real Firefox process.
No curl, no client library, no API substitute.

Usage: browser_drill.py chrome|firefox
"""
import base64, hashlib, urllib.parse, json, os, secrets, ssl, sys, time, urllib.request

BASE = "https://localhost:8443"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def api(path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        BASE + path, data=data,
        headers={"content-type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(req, context=CTX) as r:
        return json.loads(r.read().decode())


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def make_driver(kind):
    if kind == "chrome":
        from selenium.webdriver.chrome.options import Options
        o = Options()
        for a in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage",
                  "--ignore-certificate-errors", "--allow-insecure-localhost"):
            o.add_argument(a)
        o.set_capability("acceptInsecureCerts", True)
        # Real Google Chrome when a matching driver is supplied, else the
        # Chromium build the system chromedriver matches. These MUST be the
        # same major version or session creation fails outright.
        o.binary_location = os.environ.get("BROAUTH_CHROME_BINARY", "/usr/bin/chromium")
        from selenium import webdriver
        from selenium.webdriver.chrome.service import Service
        # Explicit driver path: Selenium Manager auto-download is unavailable
        # offline, but a real chromedriver is installed on this host.
        driver = os.environ.get("BROAUTH_CHROMEDRIVER", "/usr/bin/chromedriver")
        return webdriver.Chrome(service=Service(driver), options=o)
    from selenium.webdriver.firefox.options import Options
    o = Options()
    o.add_argument("-headless")
    o.set_capability("acceptInsecureCerts", True)
    o.binary_location = "/usr/bin/firefox"
    from selenium import webdriver
    from selenium.webdriver.firefox.service import Service
    return webdriver.Firefox(service=Service("/usr/bin/geckodriver"), options=o)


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
    raise AssertionError(f"timed out waiting for {what} (last error: {last})")


def main():
    kind = sys.argv[1]
    from selenium.webdriver.common.by import By

    results = {}
    # --- a real relying party, registered through DCR ---
    redirect_uri = f"http://localhost:9999/cb-{secrets.token_hex(4)}"
    client = api("/v1/oidc/register",
                 {"redirect_uris": [redirect_uri], "client_name": f"browser-drill-{kind}"})
    client_id = client["client_id"]

    verifier = secrets.token_urlsafe(64)
    challenge = b64u(hashlib.sha256(verifier.encode()).digest())
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)
    authorize = (f"{BASE}/v1/oidc/authorize?response_type=code&client_id={client_id}"
                 f"&redirect_uri={urllib.parse.quote(redirect_uri, safe='')}"
                 f"&scope=openid&state={state}&nonce={nonce}"
                 f"&code_challenge={challenge}&code_challenge_method=S256")

    email = f"browser-{kind}-{secrets.token_hex(4)}@broauth.local"
    password = "a-real-browser-password-9!"

    d = make_driver(kind)
    d.set_page_load_timeout(60)
    try:
        # 1. Unauthenticated authorize must land on the real login UI.
        d.get(authorize)
        wait_for(lambda: d.find_element(By.ID, "email"), what="login page + WASM")
        results["authorize_redirects_to_login_ui"] = "/v1/oidc/login" in d.current_url

        # 2. Register through the UI (real OPAQUE client math in WASM).
        d.find_element(By.ID, "email").send_keys(email)
        d.find_element(By.ID, "password").send_keys(password)
        d.find_element(By.ID, "register-btn").click()
        status = wait_for(
            lambda: (d.find_element(By.ID, "status").text or
                     d.find_element(By.ID, "error").text) or None,
            what="registration result")
        results["register_via_ui"] = status

        # 3. NEGATIVE: wrong password must fail visibly and must not redirect.
        d.find_element(By.ID, "password").clear()
        d.find_element(By.ID, "password").send_keys("definitely-the-wrong-password")
        d.find_element(By.ID, "auth-form").submit()
        err = wait_for(lambda: d.find_element(By.ID, "error").text or None,
                       what="wrong-password error")
        results["wrong_password_error"] = err
        results["wrong_password_stayed_on_login"] = "/v1/oidc/login" in d.current_url

        # 4. Correct password: full login + authorize/complete + real redirect.
        d.find_element(By.ID, "password").clear()
        d.find_element(By.ID, "password").send_keys(password)

        # Cookie visibility is checked while still on the BroAuth origin.
        d.find_element(By.ID, "auth-form").submit()
        landed = wait_for(lambda: redirect_uri in d.current_url or None,
                          timeout=60, what="redirect back to the relying party")
        final = d.current_url
        q = urllib.parse.parse_qs(urllib.parse.urlparse(final).query)
        results["redirected_to_rp"] = bool(landed)
        results["code_present"] = "code" in q
        results["state_echoed_correctly"] = q.get("state", [None])[0] == state
        results["authorization_code"] = q.get("code", [None])[0]

        # 5. Cookie hardening, observed from inside the real browser.
        d.get(f"{BASE}/v1/oidc/login")
        wait_for(lambda: d.find_element(By.ID, "email"), what="login page again")
        js_visible = d.execute_script("return document.cookie;")
        results["document_cookie_from_js"] = js_visible
        names = [c["name"] for c in d.get_cookies()]
        flags = {c["name"]: {"httpOnly": c.get("httpOnly"), "secure": c.get("secure"),
                             "sameSite": c.get("sameSite")} for c in d.get_cookies()}
        results["browser_cookie_names"] = names
        results["cookie_flags"] = flags
        results["session_cookie_hidden_from_js"] = all(n not in (js_visible or "") for n in names)
        results["browser"] = d.capabilities.get("browserName")
        results["browser_version"] = d.capabilities.get("browserVersion")
    finally:
        d.quit()

    # 6. The browser-obtained code must be a REAL code: redeem it over the API.
    #    Proves the UI produced genuine authorization state, not a cosmetic redirect.
    results["code_redeemed"] = None
    if results.get("authorization_code"):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
            k = Ed25519PrivateKey.generate()
            pub = k.public_key().public_bytes(serialization.Encoding.Raw,
                                              serialization.PublicFormat.Raw)
            hdr = b64u(json.dumps({"alg": "EdDSA", "typ": "dpop+jwt",
                                   "jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64u(pub)}}).encode())
            pay = b64u(json.dumps({"htm": "POST", "htu": BASE + "/v1/oidc/token",
                                   "iat": int(time.time()), "jti": secrets.token_hex(16)}).encode())
            sig = b64u(k.sign(f"{hdr}.{pay}".encode()))
            body = urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": results["authorization_code"],
                "redirect_uri": redirect_uri, "client_id": client_id,
                "code_verifier": verifier}).encode()
            req = urllib.request.Request(
                BASE + "/v1/oidc/token", data=body,
                headers={"content-type": "application/x-www-form-urlencoded",
                         "DPoP": f"{hdr}.{pay}.{sig}"})
            pay2 = b64u(json.dumps({"htm": "POST", "htu": BASE + "/v1/oidc/token",
                                    "iat": int(time.time()), "jti": secrets.token_hex(16)}).encode())
            sig2 = b64u(k.sign(f"{hdr}.{pay2}".encode()))
            with urllib.request.urlopen(req, context=CTX) as r:
                tok = json.loads(r.read().decode())
            results["code_redeemed"] = r.status
            results["got_id_token"] = "id_token" in tok

            # SECURITY: the SAME code must not redeem twice. Authorization
            # codes are single-use; a second exchange must be refused.
            try:
                req2 = urllib.request.Request(
                    BASE + "/v1/oidc/token", data=body,
                    headers={"content-type": "application/x-www-form-urlencoded",
                             "DPoP": f"{hdr}.{pay2}.{sig2}"})
                with urllib.request.urlopen(req2, context=CTX) as r2:
                    results["code_replay_rejected"] = f"ACCEPTED AGAIN ({r2.status}) - SINGLE USE VIOLATED"
            except urllib.error.HTTPError as e2:
                results["code_replay_rejected"] = f"rejected {e2.code}"
            results["got_refresh_token"] = "refresh_token" in tok
            idt = tok.get("id_token", "")
            if idt:
                claims = json.loads(base64.urlsafe_b64decode(
                    idt.split(".")[1] + "=" * (-len(idt.split(".")[1]) % 4)))
                results["id_token_nonce_matches"] = claims.get("nonce") == nonce
                results["id_token_iss"] = claims.get("iss")
        except Exception as e:  # noqa: BLE001
            results["code_redeemed"] = f"exchange failed: {e}"

    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    import urllib.parse
    main()
