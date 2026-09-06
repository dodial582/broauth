# Example relying party

A real, runnable RP built on **`openid-client` v6** — an independently
maintained OIDC library, not hand-rolled HTTP. If a standard library cannot
drive BroAuth, this is where it shows up.

```bash
cd examples/rp-app && npm install
node server.mjs                 # then open http://localhost:3000
```

Full flow: discovery → dynamic client registration → PKCE → authorize →
callback → token exchange → **ID-token validation against JWKS (done by the
library)** → userinfo → logout.

## Verified live

Driven end to end in real browsers by `tests/e2e-browser/rp_app_drill.py`:

| | Chrome 152.0.7977.82 | Firefox 140.14.0 |
|---|---|---|
| RP → BroAuth redirect | ✅ | ✅ |
| register + login on BroAuth | ✅ | ✅ |
| back at RP, signed in | ✅ | ✅ |
| `token_type` | `dpop` | `dpop` |
| **ID token validated by openid-client** | ✅ | ✅ |
| userinfo `sub` matches claims | ✅ | ✅ |
| logout clears session | ✅ | ✅ |

## Four BroAuth constraints a standard RP must know

These are real deviations. Each was hit while building this example.

**1. `redirect_uris` are globally unique across clients.** Stricter than
RFC 7591. Registering a `redirect_uri` already held by another client fails:

```
400 invalid_redirect_uri — "contains a value already registered to a different client"
```

Deliberate: with open dynamic registration, two clients sharing a redirect URI
lets a malicious registration intercept a legitimate client's authorization
codes (`migrations/0010`). The consequence is that **an RP which re-registers
on every boot works exactly once**. Persist your registration — this example
writes `client.json` and reuses it, which is what you want in production
anyway.

**2. DPoP is mandatory on the token endpoint, and `token_type` is `dpop`.**
Not `Bearer`. `openid-client` handles this through a DPoP handle; a library or
service that hard-codes `Bearer` will not work.

**3. ID tokens are signed EdDSA (Ed25519).** Discovery advertises
`id_token_signing_alg_values_supported: ["EdDSA"]` only. OIDC Discovery 1.0
says RS256 *MUST* be included, so this is a known non-conformance — an opt-in
RS256 mode exists but is not the default. A client that assumes RS256 will
reject every token.

**4. `http://` issuers need `allowInsecureRequests`.** Only relevant for the
local dev issuer; drop it against a real HTTPS deployment.

## Sharp edge worth knowing

`redirect_uri` uniqueness is global and permanent. If you burn
`http://localhost:3000/callback` during experimentation you cannot reclaim it
for a different client — pick another path:

```bash
RP_CALLBACK_PATH=/cb-dev node server.mjs
```

The example turns the library's generic `ResponseBodyError` into an actionable
message when this happens, because the raw error does not say what to do.
