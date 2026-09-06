# BroAuth

BroAuth is a self-hosted authentication service and OpenID Connect identity provider. Instead of one server holding the keys that can forge a login, the ability to issue a credential is split across multiple independent processes that must cooperate — compromising the main server alone is not enough to mint a fake identity.

## Security guarantees

- **OPAQUE** (RFC 9807, password-authenticated key exchange) — your password is never sent to or stored by the server, even hashed; a full database breach does not hand an attacker anything to run an offline dictionary attack against.
- **FROST-Ed25519** (RFC 9591, threshold signing) — every credential is signed by a *quorum* of independent signer processes, not one; no single compromised process, including the main coordinator, can forge a valid credential alone.
- **DPoP** (RFC 9449, sender-constrained tokens) — every authenticated request is cryptographically bound to a private key the client holds; a stolen token by itself is useless without that key.
- **Algorithm-confusion-proof token verification** — the verification key and algorithm are fixed at registration time in a closed type, never chosen by the token's own header, so `alg:none`, RS256↔HS256 confusion, and `kid`/`jku`/`x5u` injection attacks have no code path to reach.

No cryptographic primitive is hand-rolled anywhere in this codebase — every operation delegates to one of the audited libraries above, and `unsafe_code = "forbid"` is set workspace-wide.

## How to run it

From a clean checkout, with Docker and Docker Compose installed:

```bash
cd broauth
docker compose up --wait --build   # builds and starts postgres, 3 signers, and the coordinator
curl -sf http://localhost:8080/health
```

Then open `http://localhost:8080/v1/oidc/login` in a browser, register an account, and log in — this exercises the real OPAQUE protocol end to end, not a mock. See `docs/DEPLOYMENT.md` before running this anywhere real users will reach it; the Docker Compose stack above uses local-dev-only secrets that must be rotated first.

## Integrating an app

There is a runnable relying party in `examples/rp-app/`, built on the standard
`openid-client` library and verified end to end in real Chrome and Firefox.
Its README documents the four constraints a standard OIDC client must know
about BroAuth — global `redirect_uri` uniqueness, mandatory DPoP with
`token_type: dpop`, EdDSA-only ID tokens, and the dev-issuer HTTP caveat.

For first-party apps, `sdk/broauth-client` wraps OPAQUE and DPoP behind a
plain `fetch`. Start with `QUICKSTART.md`.

## What it is NOT

Said plainly, not oversold:

- **Not a strict OIDC-conformant provider.** It advertises `EdDSA`-only ID token signing by default (Discovery 1.0 says RS256 *MUST* be included — an optional RS256 mode exists but isn't the default), and its OIDC access tokens are `token_type: "DPoP"`, not `"Bearer"`. A relying-party library that hard-requires either will not work against it out of the box.
- **Not fully RFC 9449-conformant.** It doesn't implement the spec's optional `ath`-claim resource-server binding or the optional `dpop_jkt` authorization-code binding — both real, intentionally-scoped-out hardening options, not oversights. PKCE (mandatory on every client) already covers the interception risk `dpop_jkt` would add on top of.
- **Not post-quantum.** Ed25519/FROST-Ed25519 are classical elliptic-curve cryptography.
- **Not resistant to a compromised client device**, a real-time phishing proxy that transparently relays a live login, or an attacker who already controls a threshold of signer processes simultaneously — the threshold design reduces that last risk, it does not eliminate it.
- **Not independently audited yet.** See `docs/AUDIT_SUMMARY.md` for exactly what's been verified internally (100+ tests, 11 fuzz targets, a real admin-privilege-escalation bug found and fixed) versus what still needs outside eyes.

## Architecture

Start with `docs/AUDIT_SUMMARY.md` for the high-level picture, then `docs/SYSTEM_ARCHITECTURE.md` for the real component diagram and `docs/THREAT_MODEL.md` for attack-by-attack coverage. `docs/DESIGN_DELTA.md` records every deviation from the original design, in order, with the reasoning for each — it's the closest thing this project has to a design history.

## Reporting a security vulnerability

Please report vulnerabilities privately via **GitHub Security Advisories** on this repository (Security tab → Report a vulnerability), rather than opening a public issue. See `docs/AUDIT_COMMISSION.md` for the current state of external review.
