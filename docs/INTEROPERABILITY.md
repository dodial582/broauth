# Interoperability — Phase 3

Produced by `/engineering:deploy-checklist` Phase 3. This document exists
specifically to answer the question `docs/RELEASE_TRIAGE.md` area #3 left
open: **is there real evidence of interoperability with an actual
third-party relying party, or only with this project's own test client?**
Per this program's own rule: a self-test client is not interoperability
evidence, no matter how thorough.

## What "real" means here

`openid-client` v6.8.7 (npm, by panva — maintainer of `jose`, a widely
depended-on OIDC/OAuth client library, unaffiliated with this project) was
installed fresh and used, unmodified, for discovery, dynamic client
registration, PKCE, authorization-code exchange, ID-token validation, and
protected-resource access. This is not a library written for or by this
project. The one place a real library's default behavior does not work
against broauth today (DPoP's `alg` identifier — see
`docs/PROTOCOL_CONFORMANCE.md`) is disclosed explicitly below, with the
manual workaround used to keep testing the rest of the surface — that
workaround is not evidence of interoperability, it's a diagnostic tool used
*because* real interoperability failed at that one point.

The one piece no third-party backend library can perform — OPAQUE password
login, which happens entirely in the browser via broauth's own WASM client
— was driven through a real Chrome browser (`claude-in-chrome`), the same
way an actual end user reaches broauth's hosted login page. No real OIDC
integration ever re-implements another IdP's password protocol; they always
redirect to the IdP's own hosted login UI, exactly as tested here.

## Full flow — real evidence, this session

| Step | Tool | Result |
|---|---|---|
| Discovery | `oc.discovery()`, real library | FACT: succeeded, all required/recommended metadata fields present (`docs/PROTOCOL_CONFORMANCE.md`). |
| Dynamic client registration | Direct HTTP to broauth's own DCR endpoint (not part of `openid-client`; a separate protocol feature exercised directly) | FACT: multiple real clients registered this session. **Observation**: `redirect_uris` must be globally unique across all registered clients, not just unique per-client — a real registration attempt reusing a redirect URI already claimed by another client is rejected `400 invalid_redirect_uri`. Not evaluated as a defect (plausibly deliberate anti-confusion policy), noted for awareness. |
| PKCE (S256) generation | `oc.randomPKCECodeVerifier()`/`oc.calculatePKCECodeChallenge()`, real library | FACT. |
| Authorize URL construction | `oc.buildAuthorizationUrl()`, real library | FACT. |
| Browser login | Real Chrome, real navigation, real WASM OPAQUE client | FACT: real `register_start`/`register_finish` timings printed by the page's own WASM client (3.4ms/41.7ms, an earlier run this program; browser E2E is `docs/RELEASE_TRIAGE.md` area #4, already PASS). |
| Callback / authorization code | Real browser navigation to the registered `redirect_uri` | FACT: real, live-issued codes with correctly round-tripped `state`, observed directly via the browser tab's resulting URL, multiple times this session. |
| Token exchange | `oc.authorizationCodeGrant()`, real library, **with the DPoP defect below** | See "DPoP interop defect" — required a manual workaround to complete. |
| ID-token validation | Independently re-verified via `node:crypto` against the live-fetched JWKS (not trusting the server's claim) | FACT: signature valid, `iss` matches discovery issuer, `aud` matches `client_id`, `exp` in the future. |
| JWKS | Real fetch of `jwks_uri` from discovery metadata | FACT: real key returned, matched the `id_token`'s `kid`. |
| DPoP-protected API (`/v1/me`) | Real HTTP with a spec-shaped DPoP proof | FACT: `200`, real user data. |
| UserInfo | Real HTTP to the discovered `userinfo_endpoint` | FACT: `200`, `sub` matches `id_token`. |
| Logout | `POST /v1/token/revoke` (broauth has no RP-initiated logout endpoint — confirmed absent from discovery metadata) | FACT: `204`, and a subsequent `GET /v1/me` with the same credentials returned `401` — revocation is real, not decorative. |

## DPoP interop defect — the one real blocker found

Full detail and RFC citations in `docs/PROTOCOL_CONFORMANCE.md`. Summary:
**no default configuration of a real, current, mainstream DPoP-capable OIDC
client library can complete authentication against broauth today.**
`openid-client`'s default DPoP key (ES256/P-256) is rejected outright;
forcing it to generate an Ed25519 key still fails because the library
correctly emits the current `alg: "Ed25519"` identifier (RFC 9864, Oct
2025) while broauth accepts only the now-deprecated `alg: "EdDSA"` string.
This session's evidence for every step downstream of token exchange used a
hand-constructed proof (`manual-dpop.mjs`, plain `node:crypto`, no
third-party library) specifically to isolate and prove this is the *only*
blocker — not to claim interoperability at that specific step.

## Negative-case battery

| Attack | Result | Evidence |
|---|---|---|
| PKCE mismatch (wrong `code_verifier`) | Rejected | FACT, live this session: `400 invalid_grant` against a real, valid, unexpired code. |
| Authorization code replay | Rejected | FACT, live this session (observed repeatedly, including inadvertently during debugging): a second redemption attempt on an already-consumed code returns `400 invalid_grant`, `error_description` naming "already used" among the possibilities. |
| DPoP proof replay (identical `jti`) | Rejected | FACT, live this session: same proof against `GET /v1/me` twice — first `200`, second `401 dpop_invalid`. |
| Token tampering (flipped signature byte) | Rejected | FACT, live this session: independently re-verified with `node:crypto` against the real JWKS — tampered signature fails verification, original passes. |
| Client-mismatch / redirect_uri-mismatch on token exchange | Not independently live-fired this phase | FACT (source only): `crates/broauth-server/src/routes/oidc/token.rs` — `if code_row.client_id != req.client_id \|\| code_row.redirect_uri != req.redirect_uri { ... }`, read directly this session. Live PKCE-mismatch test above demonstrates the same general grant-validation rejection path (`invalid_grant`) is real and reachable; this specific branch was not separately live-fired to conserve session time. Recorded as a lower evidence tier deliberately, not rounded up to the same FACT-live tier as the others. |
| Malicious/unregistered redirect URI at `/authorize` | Not independently live-fired this phase | Same tier as above — `docs/COORDINATOR_AUTHORIZATION_REVIEW.md`/prior program's own account of redirect-URI exact-matching is the existing evidence; not re-verified live this specific session. |
| Access-token substitution / `ath`-class attack | **Real, positive-direction finding, not a rejection** | FACT, live this session: a request with a syntactically bogus, non-existent `access_token` string but a correctly-keyed DPoP proof succeeded (`200`) — see `docs/PROTOCOL_CONFORMANCE.md`'s `ath` finding. Listed here because this is exactly the attack class RFC 9449's `ath` claim exists to prevent, and this session's evidence shows the check that would catch it doesn't exist, not that it does. |

## What this phase does NOT claim

No formal OpenID Foundation conformance suite run was performed (would
require standing up the suite's own test harness against this deployment —
out of scope for this phase's time budget, and its own multi-hour setup is
a reasonable candidate for a dedicated future pass, not a blocker to name
here as a residual gap). "Real external RP" in this document means a real,
independent, third-party *library* — not a certified conformance test
suite and not a live, unaffiliated production relying party. This is a
meaningfully stronger claim than a self-test client, and a meaningfully
narrower one than formal certification — stated precisely so Phase 12 does
not round it up to more than what was actually proven.
