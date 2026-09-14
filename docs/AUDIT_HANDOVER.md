# Audit Handover

For the external cryptographic auditors. This document states exactly what to
verify and where. It points into the deeper material and does not repeat it:
`docs/AUDIT_COMMISSION.md` (scoping), `docs/AUDIT_BRIEF.md` (first hour),
`docs/AUDIT_NOTES.md` (per-crate contracts), `docs/SECURITY_INVARIANTS.md`,
`docs/THREAT_MODEL.md`, `docs/PROTOCOL_SPEC.md`, and `docs/DESIGN_DELTA.md`
(the numbered record of every change).

**Readiness gate: `NO-GO — audit`.** Every security claim in this repository
is self-verified: tests written red first, mutation-checked, drills against
live and published artifacts. It was produced by the same party that wrote
the code, which is precisely why it cannot clear the gate.

## What is novel, and what is not

No cryptographic primitive is implemented here. `unsafe_code = "forbid"` is
set workspace-wide, and every operation delegates to a published crate.
**What is new, and what needs manual verification, is the composition**:
OPAQUE authentication feeding sessions that are bound to DPoP keys, and
credentials and ID tokens signed by a FROST quorum that trusts a single
coordinator to decide what gets signed.

| Primitive | Crate (locked version) | Used for |
|---|---|---|
| OPAQUE (RFC 9807): Ristretto255 OPRF, TripleDH over Ristretto255 with SHA-512, Argon2 KSF | `opaque-ke` 4.0.1 (`argon2` 0.5.3, library defaults - never tuned) | Password registration and login (`crates/broauth-opaque/src/cipher_suite.rs`) |
| FROST (RFC 9591) threshold Ed25519, with DKG | `frost-ed25519` / `frost-core` 3.0.0 | Credentials and ID tokens, `min_signers`-of-`n` (`crates/broauth-frost`) |
| Ed25519 | `ed25519-dalek` 3.0.0 | DPoP proofs, device keys, verification |
| ECDSA P-256 | `p256` 0.13.2 | ES256 DPoP proofs (`crates/broauth-token/src/dpop.rs`) |
| RSA (opt-in only) | `aws-lc-rs` | RS256 ID tokens when `BROAUTH_SIGNING_ALG=RS256` |
| X25519 age encryption | `age` 0.12.1 (**pre-1.0 upstream**) | OPAQUE server setup, FROST key shares and TOTP secrets at rest; DKG round-2 transport |
| SHA-256, constant-time comparison | `sha2`, `subtle` 2.6.1 | Recovery and client secret hashes, secret comparisons |

`AUDIT_NOTES.md` records each crate's independent audit status. Also confirm:
`Cargo.lock` carries both `ed25519-dalek` 2.2.0 and 3.0.0. The workspace
manifest states that 2.2.0 is dormant behind an `opaque-ke` feature nothing
enables.

## Trust boundaries

1. **Client (browser or SDK).** The password never leaves it (OPAQUE). DPoP
   private keys are generated inside the wasm module and never exported.
   `@broauth/client` sends the session token only to the issuer's origin
   (`DESIGN_DELTA` #161). **Honest limit:** the DPoP and OPAQUE keys live in
   WASM linear memory, which same-origin script can read - an XSS on the login
   page or a malicious extension could observe them (`AUDIT_NOTES.md`). The
   mitigation is the login page's Content-Security-Policy (`DESIGN_DELTA` #164:
   `script-src 'self' 'wasm-unsafe-eval'` + inline-script hashes, no external
   origin), which bounds what injected script can run; it is not a claim the
   memory is unreadable. A reviewer should assess the CSP and hunt for any XSS
   sink on the login page and admin console, since that is the one place the
   key boundary actually depends on browser-side defence.
2. **Coordinator (`broauth-server`).** Runs the OPAQUE server, verifies DPoP,
   issues opaque session tokens, and **alone decides the bytes that are
   signed**. A compromised or buggy coordinator gets valid FROST signatures
   over anything it constructs.
3. **Signers (`broauth-signer`).** Each holds one age-encrypted key share.
   They authenticate the coordinator with a bearer token and sign whatever
   signing package it sends; they do **not** authorize content. The threshold
   protects the key, not the message.
4. **Postgres.** Sessions, single-use codes, the DPoP `jti` replay store,
   SHA-256 hashes of recovery and client secrets, age-encrypted TOTP secrets.
   Assumed confidential and integrity-protected, and not trusted to keep
   secrets from a database reader beyond that.
5. **Resource servers.** Validate opaque tokens through introspection: they
   must check `active`, the `cnf.jkt` binding and `aud`, besides the proof
   itself (`docs/DPOP_VERIFIER_CONTRACT.md`).
6. **Operator secrets.** One age identity per process, per-signer bearer
   tokens, and in RS256 mode the coordinator's RSA key.

## Verify manually, in priority order

1. **Coordinator authorization of signing input.** Trace every caller of
   `frost_sign`, `issue_credential` and `build_id_token` to authorized inputs
   (`crates/broauth-signing-input`, `docs/AUDIT_BRIEF.md`). An anonymous
   admin-credential bypass was found here and fixed (`claims_as_map`); a Kani
   attempt was inconclusive (`AUDIT_NOTES.md`). This is the top-priority item.
2. **FROST ceremony orchestration** (`crates/broauth-server/src/credential.rs`,
   `crates/broauth-signer/src/routes`):
   - DKG over HTTP with age-encrypted round-2 transport
   - nonce lifecycle: per-`ceremony_id`, single use, 60 s TTL and a
     10,000-ceremony cap (#154)
   - **a round-2 failure restarts the whole ceremony with a fresh
     `ceremony_id` and fresh nonces, excluding the failed signer.** Confirm no
     nonce is reused and that shares released for abandoned signing packages
     leak nothing.
   - Byzantine shares rejected at aggregation
   - the two `age::x25519::Identity` values in `SignerState` (transport versus
     at-rest) are the same type and easy to confuse
3. **OPAQUE integration.** Flow correlation across `start`/`finish`
   (single-use ids, 300 s expiry, #150), persistence of the server setup, user
   enumeration through timing or errors, and the untuned Argon2 parameters.
4. **DPoP (RFC 9449)** (`crates/broauth-token/src/dpop.rs`,
   `crates/broauth-server/src/dpop.rs`):
   - `alg` accepted only together with a consistent `kty`/`crv` (EdDSA/Ed25519
     and ES256/P-256 only)
   - RFC 7638 thumbprints
   - exact `htu` (#148) and `htm`
   - the `iat` window
   - `jti` replay in Postgres
   - the `ath` binding to the presented token
   - session `jkt` binding across refresh
5. **Opaque tokens and audience (RFC 8707, #153).** Resource-bound sessions
   are refused by first-party endpoints; a token cannot be substituted across
   resource servers; introspection's `resource` check.
6. **Secret handling.** Recovery and client secrets are stored as **unsalted
   SHA-256**: confirm their entropy justifies that. Recovery consume is atomic
   (single use). TOTP secrets are age-encrypted. All secret comparisons are
   constant-time.
7. **RS256 mode (off by default).** `BROAUTH_SIGNING_ALG=RS256` signs ID tokens
   with one RSA key held by the coordinator
   (`crates/broauth-server/src/rsa_signing.rs`, `id_token.rs:57-61`),
   **bypassing the FROST quorum**. Assess it as a separate, weaker trust model.

## Evidence, and its limits

- **Tests.** `cargo test --workspace` passes in CI (272 passed, 0 failed,
  35 ignored; CI run `34785788273`). The ignored security-critical tests run in
  their own CI job: Byzantine signers, mid-ceremony failure, real process
  boundaries. Fuzzing covers every attacker-reachable parser (60 s per target).
- **Out-of-the-box flow.** `examples/rp-app/e2e-smoke.mjs` drives the sample
  relying party end to end against the stack - `/login` -> OPAQUE login ->
  authorize+PKCE -> DPoP-bound token -> userinfo -> the sample protected API
  (200), with no manual configuration.
- **Published release.** Attacked in `DESIGN_DELTA` #163: cosign signatures
  5/5, multi-arch, live DPoP negative matrix, OIDC flow, signer connection
  limits, and HA failover with 0 acknowledged writes lost.
- **What that evidence is.** Availability, failover and DoS limits are
  **measured, not proven**: single runs on one host, plus CI.
- **Not implemented, not claimed.** BBS selective disclosure and post-quantum
  signatures (`docs/ARCHITECTURE_DECISION.md`).
- **Not done.** No independent review of any of the above has taken place.
  That is the purpose of this engagement.
