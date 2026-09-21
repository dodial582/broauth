# Protocol Conformance — Phase 3

**Correction, 2026-08-31** (`docs/DESIGN_DELTA.md` #112/#114,
`docs/SECURITY_INVARIANTS.md` #9a): three of the FAIL rows below are now
fixed and live-verified against the real, redeployed container — this
historical record is kept in place, not rewritten, per this project's own
documentation convention. Current status:
- **`htu` host-confusion (row below, `htu` FAIL (partial))**: fixed
  `docs/DESIGN_DELTA.md` #112 — a bare path is still accepted (no
  regression) and a full URL is checked against this deployment's own
  configured `issuer_url`, not accepted for an arbitrary host.
  **Correction, 2026-09-13:** the bare-path allowance is removed. A bare
  path names no host, so a proof minted for a different server exposing the
  same path verified here too - the host confusion the check exists to stop.
  `htu` must now equal the configured `issuer_url` (trailing `/` ignored)
  followed by the request path, exactly (`crates/broauth-server/src/dpop.rs`,
  `strip_prefix`, no allocation). The login page, admin console, SDK,
  `admin-disable-user`, drills and every test now send absolute URLs.
  Remaining deliberate strictness: no RFC 3986 normalization is applied, so a
  client that changes the scheme/host case or adds a default port is
  rejected - a false negative, never a false accept.
- **`alg` identifier currency (§ "RFC 9864" below)**: fixed
  `docs/DESIGN_DELTA.md` #112 — both `"EdDSA"` and `"Ed25519"` accepted.
- **`ath`/`Authorization` binding (§7, the two FAIL rows below)**: fixed
  `docs/DESIGN_DELTA.md` #114 — `AuthenticatedSession` now requires
  `Authorization: DPoP <access_token>`, looks the session up by that
  token's own value, and requires the proof's `ath` claim to match. Real,
  live proof against the redeployed container:
  `tests/dpop_negative_matrix_live_docker.rs`, 13/13 negative cases and
  the positive control all correct.
- **Row 49 (`Bearer` vs `DPoP` scheme)**: now genuinely enforced, not
  moot — `Authorization` is read and the `DPoP ` prefix is required
  (`crates/broauth-server/src/dpop.rs`); a bare token or a `Bearer`-prefixed
  one is rejected the same way a missing header is.

Produced by `/engineering:deploy-checklist` Phase 3, reading `docs/CURRENT_STATUS.md`,
`docs/RELEASE_TRIAGE.md`, and `docs/SECURITY_REVIEW.md` as baseline. Every
normative claim below is checked against a primary source fetched this
session, not recalled — see citations. Evidence tags: **FACT** / **EXTERNAL**
/ **INFERENCE** / **UNKNOWN**. Results: **PASS** / **FAIL** / **REVIEW** /
**WARNING** / **SKIPPED**.

Sources fetched this session: RFC 9449 (DPoP, Sept 2023), RFC 7636 (PKCE,
Sept 2015), OpenID Connect Discovery 1.0, IANA JOSE algorithms registry,
RFC 9864 (Fully-Specified Algorithms, **Oct 2025** — this is the "current
primary source" requirement doing real work: this RFC is one year old and
changes a conformance answer below that would have been wrong if answered
from general JOSE knowledge predating it).

## OpenID Connect Discovery 1.0

| Requirement | Result | Evidence |
|---|---|---|
| `/.well-known/openid-configuration` reachable at issuer | PASS | FACT: `oc.discovery()` (real `openid-client` v6.8.7) succeeded against `http://localhost:8080`. |
| `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri` present (REQUIRED) | PASS | FACT: all four present in the fetched metadata this session. |
| `userinfo_endpoint` present (RECOMMENDED) | PASS | FACT: present. |
| `issuer` value uses `https` scheme | FAIL (dev config only) | FACT: this deployment's `ISSUER_URL=http://localhost:8080`. Per the spec, `issuer` "REQUIRED. URL using the https scheme." `docs/DEPLOYMENT.md` already discloses this must be overridden for any real deployment — not a code defect, a dev-only configuration state. Not independently verified against a real HTTPS deployment this session (no such deployment exists yet — Phase 5/13 area S). |
| `end_session_endpoint` advertised | SKIPPED / not applicable | FACT: not present in discovery metadata — broauth's logout is the authenticated `POST /v1/token/revoke` API, not RP-initiated logout. Not a discovery-spec violation (the field is optional), but means no standard `buildEndSessionUrl`-style RP-initiated logout is possible; a real RP must know about this out of band. |

## RFC 7636 — PKCE

| Requirement | Result | Evidence |
|---|---|---|
| Server supports `S256` (Mandatory To Implement) | PASS | FACT: live-verified this session via a real `openid-client`-driven flow using `calculatePKCECodeChallenge` (S256). |
| Server verifies `code_verifier` against the bound `code_challenge_method` at the token endpoint (§4.6) | PASS | FACT, live: a request with a garbage `code_verifier` against a real, valid code was rejected `400 invalid_grant` this session. |
| PKCE downgrade / mismatch rejected | PASS | FACT, same live test above. |

## RFC 9449 — DPoP

| Requirement (§4.2/§4.3, MUST unless noted) | Result | Evidence |
|---|---|---|
| `typ: dpop+jwt` required | PASS | FACT: `broauth-token::verify_dpop_proof` checks `header.typ != "dpop+jwt"` (source, `crates/broauth-token/src/dpop.rs:123`). |
| `alg` MUST NOT be `none` or symmetric | PASS | FACT: hardcoded to a single asymmetric algorithm only (see below — narrower than the spec requires, not looser). |
| `jwk` MUST NOT contain a private key | PASS | FACT: only `kty`/`crv`/`x` (public components) are parsed; no private-key field exists in the struct at all (`RawJwk`, source). |
| Signature verifies against embedded `jwk` | PASS | FACT, live: real `Ed25519` signature verification confirmed working this session (successful `/v1/me`, `/userinfo` calls) and confirmed *failing* correctly on a tampered signature (independently re-verified against the live JWKS with `node:crypto`, this session). |
| `htm` matches request method | PASS | FACT, source + live. |
| `htu` matches request URI (scheme+authority+path, no query/fragment) | **FAIL (partial)** | FACT, source (`crates/broauth-server/src/dpop.rs:50-57`, self-documented as deliberately narrowed): compares against **path only**, never scheme+authority. A DPoP proof crafted with an arbitrary `htu` host will pass as long as the path matches — no host-confusion protection. Low practical severity in broauth's stated single-issuer-per-deployment model (Phase 1/2), but a real, named non-conformance with §4.3 item 9's MUST, and a real gap if this backend is ever reached via more than one hostname (see `docs/SECURITY_REVIEW.md` §3 sibling finding on deployment topology). |
| `iat` freshness window enforced | PASS | FACT, source + live (this session's proofs used real `iat`, accepted; RFC's "seconds or minutes" guidance — broauth's exact window is `AppState::dpop_validity_seconds`, not independently re-measured this phase). |
| `jti` replay rejected | PASS | FACT, live this session: identical DPoP proof (same `jti`) sent twice to `GET /v1/me` — first `200`, second `401 dpop_invalid`. |
| **`ath` claim required on protected-resource requests (§7, unconditional MUST)** | **FAIL** | FACT, source: `ath` is never read, checked, or even deserialized anywhere in `broauth-token`/`broauth-server`'s DPoP code (grepped, confirmed absent). FACT, live this session: a request to `GET /v1/oidc/userinfo` with a DPoP proof from the correct key but a **completely bogus, non-existent `access_token` string** in the `Authorization` header returned `200` with real user data. The access token value carries no authentication weight in this system — only the DPoP proof's key identity (matched to an active session by `jkt`) does. This is a real, demonstrated non-conformance with an unconditional RFC 9449 MUST, not a theoretical one. |
| **`Authorization` header with the access token required alongside the DPoP proof (§7, unconditional MUST)** | **FAIL** | FACT, source: no handler in `broauth-server` reads an `Authorization` header at all (grepped `crates/broauth-server/src/dpop.rs` and every route using `AuthenticatedSession`). Same live evidence as above. |
| Server rejects a DPoP-bound token presented as plain `Bearer` (§7.2, MUST) | REVIEW / not directly testable | INFERENCE: since the `Authorization` header is never read at all (finding above), there is no code path that distinguishes `Bearer` from `DPoP` scheme in the first place — the requirement is moot in this architecture rather than satisfied or violated by an explicit check. Recorded as REVIEW, not PASS, since "the check doesn't exist because nothing reads that header" is a different claim from "the check exists and correctly rejects." |
| `alg` restricted to a single algorithm the server supports (§4.3 item 5, local-policy MAY) | **REVIEW — real interop defect, not a spec violation per se** | FACT, source: `verify_dpop_proof` hardcodes `header.alg != "EdDSA"` — rejects everything else, including any curve/algorithm real DPoP clients commonly default to. RFC 9449 permits a server to restrict to one algorithm as local policy; the defect isn't restricting to one algorithm, it's *which one*, and that string — see next row. |

## RFC 9864 (Oct 2025) — the finding that required a current source, not memory

**RFC 9864 formally deprecates the "polymorphic" `alg: "EdDSA"` identifier** (which requires the separate `crv` field to fully determine the operation) **in favor of "fully-specified" curve identifiers `alg: "Ed25519"` / `alg: "Ed448"`.** EXTERNAL, IANA JOSE algorithms registry (fetched this session, CSV export): `EdDSA` row — `JOSE Implementation Requirements: Deprecated`, `[RFC9864, Section 2.2]`. `Ed25519` row — `Optional` (current), same reference.

**FACT, live this session**: a real, current, actively-maintained third-party
OIDC client library (`openid-client` v6.8.7 / `oauth4webapi`, by the same
author who co-chairs relevant IETF work) generates DPoP proofs for an
Ed25519 key with **`alg: "Ed25519"`** — the current, correct, fully-specified
identifier — by default, with no non-default configuration. broauth's
`verify_dpop_proof` does an exact string match against `"EdDSA"` only and
rejects `"Ed25519"` outright with `AlgorithmMismatch` → surfaces to the
client as `400 invalid_request`.

**Net effect, demonstrated live this session, not inferred**: a real,
unmodified, current, mainstream OIDC+DPoP client library **cannot complete
authentication against broauth in any of its default configurations**:
- Default (`randomDPoPKeyPair()` with no argument): generates an ES256/P-256
  key. Rejected — broauth only accepts OKP/Ed25519 keys at all (§4.2
  header.jwk.crv check).
- `randomDPoPKeyPair('EdDSA')`: generates the correct key type (OKP/Ed25519)
  but the library correctly, currently emits `alg: "Ed25519"` per RFC 9864 —
  rejected by broauth's exact-match on the now-deprecated `"EdDSA"` string.

A working request against broauth today requires **hand-constructing** the
DPoP proof with the deprecated `alg` string — which is what this session did
(`manual-dpop.mjs`, using `node:crypto` directly) to prove the rest of the
protocol surface works. No mainstream library ships this by default; an
integrating developer would need custom code specifically to downgrade to a
deprecated identifier to interoperate.

## Result once the two DPoP defects above are worked around

FACT, live this session, using a hand-constructed but otherwise fully
RFC 9449-shaped proof (`alg: "EdDSA"`, OKP/Ed25519, correct `htm`/`htu`/
`iat`/`jti`) against the real running container:
- Token exchange: `200`, real `access_token`/`id_token`.
- `id_token` signature independently verified against the live-fetched
  `/.well-known/jwks.json` using `node:crypto` directly (not trusting the
  server's or a library's own claim of validity) — **verified: true**.
  `iss` matches discovery `issuer`; `aud` matches `client_id`; `exp` in the
  future.
- `GET /v1/me` (DPoP-bound): `200`, real user data.
- `GET /v1/oidc/userinfo`: `200`, `sub` matches `id_token`'s `sub`.
- `POST /v1/token/revoke` (logout): `204`.
- Post-revoke `GET /v1/me`: `401 dpop_invalid` — revocation genuinely takes
  effect immediately, confirmed live, not just a decorative `204`.

> **UNVERIFIED (reconciliation 2026-09-21):** this whole results block rests on "live this session" — it names no commit, image digest, or Actions run, so it cannot be re-checked. Would be verified by re-running the same exchange against a named image digest and recording the commit: `examples/quickstart.mjs` independently verifies the `id_token` against the live JWKS, and `crates/broauth-server/tests/api_tests.rs::full_register_login_me_revoke_flow_succeeds` asserts the post-revoke `401`.

**Once past the alg-identifier defects, the rest of the flow is fully
protocol-correct and was proven so this session with live evidence, not
assumption.**

## Summary

| Category | Result (as of Phase 3) | Current status (2026-08-31) |
|---|---|---|
| OIDC Discovery | PASS (dev-only `http` issuer noted, expected) | Unchanged |
| PKCE (RFC 7636) | PASS | Unchanged |
| DPoP proof structure/signature/replay/freshness (RFC 9449 §4) | PASS, one partial (`htu` path-only) | **Fixed** (`docs/DESIGN_DELTA.md` #112) |
| DPoP resource-access binding (RFC 9449 §7 — `ath`, `Authorization` header) | **FAIL** — real, unconditional MUST requirements, not implemented | **Fixed, live-verified** (`docs/DESIGN_DELTA.md` #114) |
| DPoP algorithm identifier currency (RFC 9864) | **FAIL** — blocks all mainstream client defaults | **Fixed** (`docs/DESIGN_DELTA.md` #112) |
| Everything downstream of a working DPoP proof | PASS, live-verified end-to-end | Unchanged |

Do not round any of the FAIL rows above up to PASS in Phase 12 — they are
concrete, evidenced, and each has a clear, small, well-understood fix
(compare full `htu`, add `ath`/`Authorization` checking per §7, accept/emit
`alg: "Ed25519"` — RFC 9864 §3's own migration guidance covers exactly this
kind of transition). None require a security-model redesign; all are
real-world interoperability blockers as shipped today.
