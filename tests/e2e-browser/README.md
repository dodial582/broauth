# Real-browser and external-RP evidence

These are the only tests in this repository that constitute **browser
evidence**. Everything else — `cargo test`, the load generators, `curl` — is
API evidence and does not substitute for them.

Each script drives the **actual served UI** (`/v1/oidc/login`, which runs the
real OPAQUE client compiled to WASM) in a **real browser process**, over
**real TLS** through the **real nginx reverse proxy**, against the real
coordinator, Postgres and FROST signers.

## Prerequisites

```sh
docker compose -f docker-compose.yml -f docker-compose.proxy.yml up -d --wait
cd tests/e2e-browser && npm install     # for the external-RP test only
```

**Driver/browser version pinning matters.** The chromedriver and the browser
must share a major version or session creation fails outright. The scripts
default to `/usr/bin/chromium` (which the *system* chromedriver matches) and
accept `BROAUTH_CHROME_BINARY` / `BROAUTH_CHROMEDRIVER` to point at any other
pair. **Real Google Chrome is driven by supplying a matching driver:**

```sh
npm install chromedriver@152          # match your google-chrome major version
BROAUTH_CHROME_BINARY=/usr/bin/google-chrome \
BROAUTH_CHROMEDRIVER=$PWD/node_modules/chromedriver/lib/chromedriver/chromedriver \
  python3 browser_drill.py chrome
```

Versions observed at time of writing:

| Component | Version at time of writing |
|---|---|
| chromedriver | 150.0.7871.181 |
| chromium | 150.0.7871.181 — **matches** |
| google-chrome | 152.0.7977.75 — driven with `chromedriver@152` from npm (**real Chrome evidence obtained**) |
| geckodriver / firefox | 0.33.0 / 140.13.0esr — works |

Chromium is the same Blink/V8 engine but is not the branded Chrome build, so a
Chromium run must be reported as *Chromium*, never relabelled as Chrome. Both
have now been run separately.

Selenium Manager's driver auto-download does not work offline here, so both
scripts pass an explicit `Service(...)` path.

## The scripts

| Script | Proves |
|---|---|
| `browser_drill.py chrome\|firefox` | authorize → real login UI; registration and login through the UI; **wrong password** rejected visibly without redirecting; full PKCE authorize → callback with `code` and echoed `state`; the code redeems for real tokens with a matching `nonce`; `document.cookie` is empty while `broauth_session` carries `httpOnly`/`secure`/`SameSite=Lax`, observed from inside the browser; and the **same code cannot be redeemed twice** (single-use, checked with a fresh DPoP proof so it isolates code reuse from proof replay) |
| `browser_totp_drill.py chrome\|firefox <state.json>` | the TOTP form **reveals itself** after a correct password (regression cover for DESIGN_DELTA item 137, where the page had no TOTP support at all); a **wrong code** fails visibly and leaves the form usable; a correct code completes the whole flow to a redeemable code |
| `browser_complete.py <authorize_url> <email> <password> <redirect_prefix>` | helper: completes the human leg in a real browser and prints the final redirect URL, so the external RP never touches BroAuth UI internals |
| `rp_interop.mjs` | an **independently maintained** client (`openid-client` v6) driven only by BroAuth's public discovery document: discovery, dynamic client registration, PKCE, DPoP-bound token exchange, **its own ID-token validation**, userinfo, refresh |

The TOTP drill needs an enrolled account, seeded by the Rust half (which owns
the OPAQUE client):

```sh
BROAUTH_DRILL_BASE=https://localhost:8443 BROAUTH_DRILL_FILE=/tmp/totp.json \
  cargo test --test operability_drills drill_seed_totp -- --ignored --nocapture
python3 browser_totp_drill.py chrome /tmp/totp.json
```

`drill_seed_totp` leaves the enrolment **pending**; the drill confirms it.
Re-running against an already-confirmed account reports
`404 (already confirmed)` and continues — enrolment is single-use by design.

## Two behaviours these scripts must work around (both correct)

1. **TOTP replay cache.** The code used to confirm enrolment cannot be reused
   to log in within the same 30-second step — the server enforces a mandatory
   replay cache. The drill waits for a fresh step; reusing the code would
   measure that defence rather than the browser flow.
2. **Self-signed TLS.** `docker/nginx/certs/` holds a locally generated
   certificate, so the browsers run with `acceptInsecureCerts` and Node with
   `NODE_TLS_REJECT_UNAUTHORIZED=0`. That is a statement about the fixture
   only: **nothing here verifies certificate validation**, and no result from
   these scripts should be read as evidence about it.

## What these do NOT cover

Logout / post-logout behaviour — **the minimal login page exposes no logout
control at all**, so there is nothing to drive; this is a product gap, not a
test gap. Also uncovered: browser-driven refresh, revocation/account-disable
observed from the browser, and any engine besides Google Chrome, Chromium and
Firefox.
