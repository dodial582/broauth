#!/usr/bin/env python3
"""Drives the example relying party (examples/rp-app) in a REAL browser.

This is the integration proof: a user clicks "Sign in with BroAuth" on a
third-party app, authenticates on BroAuth, and lands back signed in — with the
ID token validated by `openid-client`, not by us.

    cd examples/rp-app && RP_CALLBACK_PATH=/cb-demo node server.mjs &
    python3 tests/e2e-browser/rp_app_drill.py chrome|firefox

Real Chrome needs a matching driver:
    BROAUTH_CHROME_BINARY=/usr/bin/google-chrome \
    BROAUTH_CHROMEDRIVER=/path/to/chromedriver-152 python3 ... chrome
"""
import json
import os
import secrets
import sys
import time

from selenium import webdriver
from selenium.webdriver.common.by import By

RP = os.environ.get("RP_BASE", "http://localhost:3000")


def make_driver(kind):
    if kind == "chrome":
        from selenium.webdriver.chrome.options import Options
        from selenium.webdriver.chrome.service import Service

        o = Options()
        for a in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage",
                  "--ignore-certificate-errors"):
            o.add_argument(a)
        o.binary_location = os.environ.get("BROAUTH_CHROME_BINARY", "/usr/bin/chromium")
        driver = os.environ.get("BROAUTH_CHROMEDRIVER", "/usr/bin/chromedriver")
        return webdriver.Chrome(service=Service(driver), options=o)
    from selenium.webdriver.firefox.options import Options
    from selenium.webdriver.firefox.service import Service

    o = Options()
    o.add_argument("-headless")
    o.binary_location = os.environ.get("BROAUTH_FIREFOX_BINARY", "/usr/bin/firefox")
    return webdriver.Firefox(
        service=Service(os.environ.get("BROAUTH_GECKODRIVER", "/usr/bin/geckodriver")),
        options=o,
    )


def wait_for(fn, timeout=60, what="condition"):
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
    kind = sys.argv[1] if len(sys.argv) > 1 else "chrome"
    results = {"browser_kind": kind}
    email = f"rp-{secrets.token_hex(4)}@example.com"
    password = "correct horse battery staple"

    d = make_driver(kind)
    d.set_page_load_timeout(60)
    try:
        results["browser_version"] = d.capabilities.get("browserVersion")

        # 1. The RP's own landing page, signed out.
        d.get(RP)
        wait_for(lambda: d.find_element(By.LINK_TEXT, "Sign in with BroAuth"),
                 what="RP landing page")
        results["rp_shows_signin"] = True

        # 2. Click through to BroAuth. This is a real cross-origin redirect.
        d.find_element(By.LINK_TEXT, "Sign in with BroAuth").click()
        # Wait for the field to be genuinely interactable, not merely present:
        # the page boots a WebAssembly OPAQUE client first, and typing into it
        # before that finishes throws.
        wait_for(
            lambda: (e := d.find_element(By.ID, "email")).is_displayed()
            and e.is_enabled()
            and e,
            what="BroAuth login UI to become interactable",
        )
        results["redirected_to_broauth"] = "/v1/oidc/login" in d.current_url

        # 3. Create the account and sign in, on BroAuth's own page.
        d.find_element(By.ID, "email").send_keys(email)
        d.find_element(By.ID, "password").send_keys(password)
        d.find_element(By.ID, "register-btn").click()
        wait_for(lambda: d.find_element(By.ID, "status").text or None,
                 what="registration to complete")
        d.find_element(By.ID, "auth-form").submit()

        # 4. Back at the RP, signed in.
        wait_for(lambda: "Signed in" in d.page_source or None, timeout=60,
                 what="RP to show a signed-in session")
        results["returned_to_rp"] = d.current_url.startswith(RP)
        body = d.find_element(By.TAG_NAME, "pre").text
        session = json.loads(body)
        results["token_type"] = session.get("token_type")
        results["id_token_validated_by_library"] = session.get(
            "id_token_validated_by_library")
        results["claims_iss"] = session["claims"]["iss"]
        results["claims_sub_present"] = bool(session["claims"].get("sub"))
        results["userinfo_sub_matches"] = (
            session["userinfo"]["sub"] == session["claims"]["sub"])

        # 5. THE HALF THAT IS USUALLY MISSING: call the developer's own API
        #    with the DPoP-bound token. The RP holds the key it minted for the
        #    token exchange and signs a fresh proof for this request; the
        #    resource server verifies that proof and introspects the token to
        #    confirm it is bound to that same key.
        d.find_element(By.ID, "call-api").click()
        wait_for(lambda: d.find_elements(By.ID, "api-result") or None,
                 what="the protected API response to come back")
        api = json.loads(d.find_element(By.ID, "api-result").text)
        results["api_status"] = api["status"]
        results["api_sub_matches_id_token"] = (
            api.get("body", {}).get("sub") == session["claims"]["sub"])
        results["api_reported_jkt"] = bool(api.get("body", {}).get("jkt"))

        # 6. Logout clears the RP session.
        d.find_element(By.LINK_TEXT, "Log out").click()
        wait_for(lambda: d.find_element(By.LINK_TEXT, "Sign in with BroAuth"),
                 what="RP to return to signed-out state")
        results["logout_clears_session"] = True
    finally:
        d.quit()

    print(json.dumps(results, indent=2))
    required = ["rp_shows_signin", "redirected_to_broauth", "returned_to_rp",
                "id_token_validated_by_library", "userinfo_sub_matches",
                "api_sub_matches_id_token", "api_reported_jkt",
                "logout_clears_session"]
    if results.get("api_status") != 200:
        missing_api = f"protected API returned {results.get('api_status')}, expected 200"
        raise SystemExit(f"FAILED: {missing_api}")
    missing = [k for k in required if not results.get(k)]
    if missing:
        raise SystemExit(f"FAILED: {missing}")


if __name__ == "__main__":
    main()
