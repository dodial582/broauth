#!/usr/bin/env python3
"""Completes the human leg of an OIDC flow in a REAL browser and prints the
final redirect URL. Used by the external-RP interop test so that the RP
library never touches BroAuth's UI internals - it only ever sees an
authorization URL going in and a redirect URL coming back, exactly as a real
relying party would.

Usage: browser_complete.py <authorize_url> <email> <password> <redirect_prefix>
"""
import sys, time
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service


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
    authorize, email, password, prefix = sys.argv[1:5]
    o = Options()
    for a in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage",
              "--ignore-certificate-errors", "--allow-insecure-localhost"):
        o.add_argument(a)
    o.set_capability("acceptInsecureCerts", True)
    o.binary_location = "/usr/bin/chromium"
    d = webdriver.Chrome(service=Service("/usr/bin/chromedriver"), options=o)
    d.set_page_load_timeout(60)
    try:
        d.get(authorize)
        wait_for(lambda: d.find_element(By.ID, "email"), what="login UI")
        d.find_element(By.ID, "email").send_keys(email)
        d.find_element(By.ID, "password").send_keys(password)
        d.find_element(By.ID, "register-btn").click()
        wait_for(lambda: d.find_element(By.ID, "status").text or None,
                 what="registration to finish")
        d.find_element(By.ID, "auth-form").submit()
        wait_for(lambda: prefix in d.current_url or None, what="redirect back to RP")
        print(d.current_url)
    finally:
        d.quit()


if __name__ == "__main__":
    main()
