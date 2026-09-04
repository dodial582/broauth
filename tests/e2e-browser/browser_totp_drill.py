#!/usr/bin/env python3
"""Real-browser TOTP evidence.

Regression-proves DESIGN_DELTA item 137 in an actual browser: the served login
page previously had NO TOTP support at all, silently locking out every enrolled
account. That fix has never had an automated browser test.

Reads the state written by `drill_seed_totp` (Rust), confirms the pending
enrolment over the API, then drives the REAL UI: wrong code must fail visibly
and keep the form usable; the correct code must complete the whole OIDC
authorize flow through to a real authorization code at the relying party.

Usage: browser_totp_drill.py chrome|firefox <state.json>
"""
import base64, hashlib, hmac, json, os, secrets, ssl, struct, sys, time
import urllib.parse, urllib.request

BASE = "https://localhost:8443"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def totp_now(secret_b32, offset=0):
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    counter = int(time.time()) // 30 + offset
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def dpop(seed_b64, htm, htu, ath=None):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    seed = base64.urlsafe_b64decode(seed_b64 + "=" * (-len(seed_b64) % 4))
    k = Ed25519PrivateKey.from_private_bytes(seed)
    pub = k.public_key().public_bytes(serialization.Encoding.Raw,
                                      serialization.PublicFormat.Raw)
    hdr = b64u(json.dumps({"alg": "EdDSA", "typ": "dpop+jwt",
                           "jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64u(pub)}}).encode())
    payload = {"htm": htm, "htu": htu, "iat": int(time.time()), "jti": secrets.token_hex(16)}
    if ath:
        payload["ath"] = ath
    pay = b64u(json.dumps(payload).encode())
    return f"{hdr}.{pay}.{b64u(k.sign(f'{hdr}.{pay}'.encode()))}"


def make_driver(kind):
    from selenium import webdriver
    if kind == "chrome":
        from selenium.webdriver.chrome.options import Options
        from selenium.webdriver.chrome.service import Service
        o = Options()
        for a in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage",
                  "--ignore-certificate-errors", "--allow-insecure-localhost"):
            o.add_argument(a)
        o.set_capability("acceptInsecureCerts", True)
        # Real Google Chrome when a matching driver is supplied, else the
        # Chromium build the system chromedriver matches. These MUST be the
        # same major version or session creation fails outright.
        o.binary_location = os.environ.get("BROAUTH_CHROME_BINARY", "/usr/bin/chromium")
        driver = os.environ.get("BROAUTH_CHROMEDRIVER", "/usr/bin/chromedriver")
        return webdriver.Chrome(service=Service(driver), options=o)
    from selenium.webdriver.firefox.options import Options
    from selenium.webdriver.firefox.service import Service
    o = Options()
    o.add_argument("-headless")
    o.set_capability("acceptInsecureCerts", True)
    o.binary_location = "/usr/bin/firefox"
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
    raise AssertionError(f"timed out waiting for {what} (last: {last})")


def main():
    kind, path = sys.argv[1], sys.argv[2]
    st = json.load(open(path))
    from selenium.webdriver.common.by import By

    secret = urllib.parse.parse_qs(
        urllib.parse.urlparse(st["otpauth_url"]).query)["secret"][0]
    results = {"browser_kind": kind}

    # Confirm the pending enrolment over the API (needs the seeded session).
    ath = b64u(hashlib.sha256(st["session_id"].encode()).digest())
    req = urllib.request.Request(
        BASE + "/v1/auth/totp/confirm",
        data=json.dumps({"totp_code": totp_now(secret)}).encode(),
        headers={"content-type": "application/json",
                 "Authorization": f"DPoP {st['session_id']}",
                 "DPoP": dpop(st["login_key_seed"], "POST", "/v1/auth/totp/confirm", ath)})
    try:
        with urllib.request.urlopen(req, context=CTX) as r:
            results["totp_confirm_status"] = r.status
    except urllib.error.HTTPError as e:
        # 404 = no PENDING secret, i.e. this account was already confirmed by
        # an earlier run. Enrolment is single-use by design, not a failure.
        results["totp_confirm_status"] = f"{e.code} (already confirmed)"
        if e.code != 404:
            raise

    # A fresh RP for the browser leg.
    redirect_uri = f"http://localhost:9999/totp-{secrets.token_hex(4)}"
    reg = urllib.request.Request(
        BASE + "/v1/oidc/register",
        data=json.dumps({"redirect_uris": [redirect_uri],
                         "client_name": f"totp-drill-{kind}"}).encode(),
        headers={"content-type": "application/json"})
    with urllib.request.urlopen(reg, context=CTX) as r:
        client_id = json.loads(r.read().decode())["client_id"]

    verifier = secrets.token_urlsafe(64)
    challenge = b64u(hashlib.sha256(verifier.encode()).digest())
    state = secrets.token_urlsafe(16)
    authorize = (f"{BASE}/v1/oidc/authorize?response_type=code&client_id={client_id}"
                 f"&redirect_uri={urllib.parse.quote(redirect_uri, safe='')}"
                 f"&scope=openid&state={state}"
                 f"&code_challenge={challenge}&code_challenge_method=S256")

    d = make_driver(kind)
    d.set_page_load_timeout(60)
    try:
        d.get(authorize)
        wait_for(lambda: d.find_element(By.ID, "email"), what="login UI")
        d.find_element(By.ID, "email").send_keys(st["email"])
        d.find_element(By.ID, "password").send_keys(st["password"])
        d.find_element(By.ID, "auth-form").submit()

        # The TOTP form must REVEAL itself - this is the item-137 behaviour.
        wait_for(lambda: d.find_element(By.ID, "totp-form").is_displayed(),
                 what="TOTP form to appear after correct password")
        results["totp_form_revealed"] = True
        results["still_on_login_page"] = "/v1/oidc/login" in d.current_url

        # NEGATIVE: a wrong code must fail visibly and leave the form usable.
        d.find_element(By.ID, "totp-code").send_keys("000000")
        d.find_element(By.ID, "totp-form").submit()
        err = wait_for(lambda: d.find_element(By.ID, "error").text or None,
                       what="wrong-TOTP error")
        results["wrong_totp_error"] = err
        results["totp_form_still_usable"] = d.find_element(By.ID, "totp-form").is_displayed()
        results["wrong_totp_did_not_redirect"] = redirect_uri not in d.current_url

        # CORRECT code completes the whole flow.
        #
        # Wait for a FRESH 30s step first. The confirm call above already
        # consumed the current step's code, and the server enforces a
        # mandatory TOTP replay cache (`try_claim_step`) - reusing the same
        # code inside its window is correctly rejected. Reusing it here would
        # measure that replay defence, not the browser TOTP flow.
        step_wait = 30 - (int(time.time()) % 30) + 1
        results["waited_for_fresh_totp_step_s"] = step_wait
        time.sleep(step_wait)
        box = d.find_element(By.ID, "totp-code")
        box.clear()
        box.send_keys(totp_now(secret))
        d.find_element(By.ID, "totp-form").submit()
        try:
            wait_for(lambda: redirect_uri in d.current_url or None, timeout=60,
                     what="redirect to RP after correct TOTP")
        except AssertionError:
            results["page_error_on_correct_totp"] = d.find_element(By.ID, "error").text
            results["current_url"] = d.current_url
            print(json.dumps(results, indent=2))
            raise
        q = urllib.parse.parse_qs(urllib.parse.urlparse(d.current_url).query)
        results["redirected_to_rp"] = True
        results["code_present"] = "code" in q
        results["state_echoed_correctly"] = q.get("state", [None])[0] == state
        code = q.get("code", [None])[0]
        results["browser_version"] = d.capabilities.get("browserVersion")
    finally:
        d.quit()

    # The code from a TOTP-gated browser login must redeem for real tokens.
    if code:
        k_seed = secrets.token_bytes(32)
        body = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": redirect_uri, "client_id": client_id,
            "code_verifier": verifier}).encode()
        req = urllib.request.Request(
            BASE + "/v1/oidc/token", data=body,
            headers={"content-type": "application/x-www-form-urlencoded",
                     "DPoP": dpop(b64u(k_seed), "POST", "/v1/oidc/token")})
        with urllib.request.urlopen(req, context=CTX) as r:
            tok = json.loads(r.read().decode())
        results["code_redeemed"] = r.status
        results["got_id_token"] = "id_token" in tok

    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
