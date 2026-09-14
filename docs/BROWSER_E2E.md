# Browser Security — Phase 4

Produced by `/engineering:deploy-checklist` Phase 4, reading `docs/CURRENT_STATUS.md`
and `docs/PROTOCOL_CONFORMANCE.md`/`docs/INTEROPERABILITY.md` (Phase 3) as
baseline. Evidence tags: **FACT** / **EXTERNAL** / **INFERENCE** / **UNKNOWN**.

## The real path, end to end

`HTML → JS → WASM → HTTP → BroAuth → PostgreSQL → OAuth state → callback →
tokens/session → protected resource`. **FACT, proven multiple times across
this program**, most recently and completely in Phase 3: real Chrome, real
WASM OPAQUE client (`register_start`/`register_finish` timings shown
on-page), real DPoP-authenticated `fetch()` to `/v1/oidc/authorize/complete`,
real top-level navigation carrying the session cookie back through
`/v1/oidc/authorize` to a real callback with a live-issued code, real token
exchange, real DPoP-protected `/v1/me` and `/v1/oidc/userinfo`, real
`/v1/token/revoke` logout with confirmed-effective revocation. Not repeated
in full this phase — see Phase 3 for the transcript. This phase adds what
Phase 3's protocol-focused lens didn't cover: headers, CSP/CORS, and the
BFF question.

## Login page source (read in full this phase, not excerpted)

`GET /v1/oidc/login` serves a minimal, framework-free, no-external-dependency
page. Notable, by direct reading:
- Absolute WASM import path (`/v1/oidc/login/pkg/broauth_web.js`), with an
  inline comment explaining a prior relative-path bug this fixed
  (`docs/DESIGN_DELTA.md` item 44) — not re-broken.
- All dynamic content set via `textContent`, never `innerHTML` — no obvious
  DOM-based XSS sink in this page. **Not exhaustively fuzzed this phase** —
  this is a read of the one page that exists, not a penetration test of the
  full input space.
- The password is never transmitted — only OPAQUE protocol messages
  (`opaque_message1/2/3`). Email travels in the JSON body in clear text
  (necessary — it's an identifier, not itself a secret), over plain HTTP in
  this dev deployment (known, disclosed elsewhere: production must be
  HTTPS).
- `fetch("/v1/oidc/authorize/complete", { redirect: "manual", ... })`
  followed by a genuine `window.location.href` top-level navigation — a
  deliberate, correct pattern (fetch can't read `Set-Cookie` from JS
  regardless; the cookie is received and stored by the browser on the
  fetch response itself, since the request is same-origin, then carried by
  the subsequent real navigation).

## Cookies

FACT, re-read from source this phase (`crates/broauth-server/src/routes/oidc/authorize.rs:186-188`):
`.http_only(true).secure(true).same_site(SameSite::Lax)` on the
`browser_sessions` cookie. Matches prior programs' citations — re-verified,
not just re-asserted. Behaviorally confirmed in a real browser earlier this
program (`document.cookie` returns empty on the same origin).

**Dev-environment note, not a defect**: `Secure` is correctly set even
though this deployment runs over plain HTTP — this works today only
because Chrome (and other modern browsers) special-case `localhost` as an
implicitly secure context. Testing against any other plain-HTTP host
(a staging IP, a non-localhost hostname before TLS is wired up) would
silently fail to set/send this cookie, breaking login in a way that could
read as a mysterious bug rather than the correct, intended behavior of a
`Secure` cookie over non-HTTPS. Worth a line in `docs/DEPLOYMENT.md` if not
already there (not independently checked this phase).

## CSRF

**Login CSRF**: INFERENCE, re-confirmed this phase by reading the actual
client code — `login/finish` and `authorize/complete` both require a DPoP
proof signed by a client-held private key established via a real, just-completed
OPAQUE exchange. A cross-site attacker who can only cause the victim's
browser to send ambient-cookie requests (classic CSRF) cannot forge either
of these — they have no access to the victim's DPoP private key or OPAQUE
session state. No CSRF token exists in the login form, and none is needed
for these two steps given that binding.

**The one genuinely cookie-only-authenticated step**: the final `GET
/v1/oidc/authorize` (reads the session cookie to mint a code). Its
CSRF-relevant protection is the standard OAuth `state` + PKCE
`code_challenge` binding, already live-verified this program (Phase 3: a
generated `state` round-tripped correctly through a real flow). Not
independently re-attacked as a live cross-site forgery this phase (would
require a second, genuinely different origin serving a malicious page —
out of this phase's time budget); reasoned from protocol mechanics and
confirmed-present controls, consistent with the prior program's own
framing of this exact point.

## Security response headers

FACT, live this session against the running container:

| Header | Present? | Note |
|---|---|---|
| `Content-Security-Policy` | **Yes** (2026-09-14, `docs/DESIGN_DELTA.md` #164) | Set on the login page and admin console: `default-src 'self'`, `script-src 'self' 'wasm-unsafe-eval'` plus each page's inline-script SHA-256, no external origin. Verified live and in a browser (no violations, register/login work). `crates/broauth-server/src/security.rs`. |
| `X-Frame-Options` / `frame-ancestors` | **No** | The login page can be framed by any origin; no live clickjacking PoC attempted this phase (out of budget), but the header simply isn't there to prevent it. |
| `X-Content-Type-Options: nosniff` | **No** | Content-Type is correctly set on JS (`text/javascript`) and WASM (`application/wasm`) assets, which is the primary protection; `nosniff` would be defense-in-depth on top of that, absent. |
| `Referrer-Policy` | **No** | Not set. Low practical severity today (the login page doesn't link anywhere external), but worth setting given the callback URL carries a short-lived authorization code in its query string. |
| `Strict-Transport-Security` | **No** | Expected/correct to be absent on plain HTTP in dev; must be added at the reverse-proxy/TLS-termination layer in any real deployment — not this server's job to set over HTTP, and not yet verified over a real HTTPS deployment (no such deployment exists — Phase 1 area 19/S, still open). |

## CORS — the significant finding of this phase

FACT, live this session: **no CORS headers are returned anywhere**, on
any endpoint checked:
- `GET /.well-known/openid-configuration`, `GET /.well-known/jwks.json`: no
  `Access-Control-Allow-Origin` even when a foreign `Origin` header is sent.
  OpenID Connect Discovery 1.0 (fetched Phase 3) explicitly says the
  discovery endpoint "SHOULD support the use of CORS... to enable
  JavaScript Clients and other Browser-Based Clients to access it" — a
  SHOULD, not violated as a hard conformance failure, but a real, live,
  confirmed gap.
- `OPTIONS /v1/oidc/token` with `Origin`/`Access-Control-Request-Method`
  (a real CORS preflight): `405 Method Not Allowed`, `allow: POST`, **no
  CORS headers at all** — a browser would treat this as "CORS not
  permitted" and block the actual request before it's ever sent.

**What this means, concretely, answering this phase's own question
("determine objectively whether BFF is required")**:

- **Confidential/server-side RPs**: not affected. The authorization-code
  exchange happens server-to-server (proven working in Phase 3 via a real
  Node.js backend) — browser CORS enforcement never applies to
  server-to-server HTTP calls. No BFF requirement beyond what OAuth
  already implies for this client class.
- **Pure browser-only SPA clients with no backend, hosted on a different
  origin than broauth-server** (the overwhelmingly common real-world shape
  for a hosted, third-party-integrated IdP — a customer's `app.example.com`
  talking to a separately-hosted `auth.example.com`): **currently
  non-functional for direct client-side integration.** Every fetch from
  such an SPA's own JS to `/v1/oidc/token`, `/v1/me`, `/v1/oidc/userinfo`,
  or the discovery/JWKS endpoints would be blocked by the browser itself
  before the request is even sent, given the complete absence of
  `Access-Control-Allow-Origin`. **A BFF (or hosting the SPA on the exact
  same origin as broauth-server, which is broauth's own login page's
  current architecture but not a realistic pattern for a third-party
  integrator) is not merely recommended for this client class — it is
  currently mandatory**, as a direct, evidenced consequence of the missing
  CORS configuration, not a general architectural opinion.

This is a genuinely different and more concrete answer than "BFFs are
generally a good idea" — it's "this specific gap makes the non-BFF
architecture impossible today," and it was only visible by testing from a
browser's actual enforcement model, which Phase 3's Node.js-based
real-RP testing structurally could not surface (Node's `fetch` doesn't
enforce CORS at all).

## Token exposure to JavaScript

FACT: the `access_token` (an opaque session reference) is returned in the
JSON body of `/v1/oidc/token` and is therefore necessarily visible to
whatever JS makes that call — normal and expected for any client-side
token consumption, not a defect. The `browser_sessions` cookie remains
`HttpOnly` throughout (confirmed above) — the one piece of session state
that must never be JS-visible, isn't.

## Sensitive URL leakage

FACT: the authorization code and `state` travel in the final redirect's
query string, standard OAuth shape. Mitigated by short lifetime and
single-use consumption (Phase 2, atomic `UPDATE...WHERE consumed_at IS
NULL`). `Referrer-Policy` being unset (above) is the one place this could
compound — if a page reached via that URL later links to a third party
without its own `Referrer-Policy`, the code-bearing URL could leak via the
`Referer` header. This is normally the relying party's own page's
responsibility, not broauth's, but broauth's own login/callback surfaces
also don't set it, so the gap exists on both sides of a real integration
today.

## Static/WASM asset integrity

FACT: assets are served same-origin (not from a third-party CDN), with
correct `Content-Type` (`text/javascript`, `application/wasm`) and caching
headers (`ETag`, `Last-Modified`). No Subresource Integrity attributes
exist (there's no `<script src>` tag to attach one to — the WASM module is
loaded via a JS `import`, not a tag) — SRI matters most for cross-origin
CDN-hosted assets; its absence here for same-origin, server-controlled
assets is standard practice, not a gap.

## Error/failure behavior

FACT, live this session: a malformed `/v1/oidc/authorize` request (missing
required params) returns `400 Bad Request`, `text/plain; charset=utf-8`,
a generic deserialization error naming only the missing field — no stack
trace, internal file path, or database detail observed in any error
response checked this phase. A script-injection-shaped `client_id` value
was not reflected anywhere in the (unrelated, earlier-triggered) error
response — inconclusive as a full XSS-fuzzing pass, but no reflection
found in what was checked.

## Summary

| Area | Result |
|---|---|
| Full browser path (WASM→HTTP→DB→callback→session→API) | PASS, proven repeatedly this program |
| Cookie flags (Secure/HttpOnly/SameSite) | PASS, source-verified this phase |
| Login CSRF | PASS by design (DPoP+OPAQUE binding), not independently attacked live |
| Logout | PASS, live-verified (Phase 3): revocation is real and immediate |
| CSP | **PASS** — set on HTML pages, hash-based, no external origin (#164) |
| X-Frame-Options / clickjacking protection | **FAIL** — absent |
| CORS | **FAIL** — absent everywhere, blocks an entire client architecture class |
| Token exposure to JS | PASS — correct by design |
| Static asset integrity | PASS — same-origin, correctly typed |
| Error/failure info leakage | PASS — no leakage found in what was checked |
| BFF requirement | **Answered concretely**: not required for server-side RPs (proven working); currently mandatory for cross-origin browser-only SPA clients, as a direct consequence of the CORS gap above |
