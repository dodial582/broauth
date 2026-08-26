> **Known-stale note (added when found, not silently fixed):** the KDF step below (`device_sk = HKDF(export_key)`) is superseded by `PROTOCOL_SPEC.md`, which corrects it to `HKDF(export_key ‖ device_local_seed)` — a single deterministic key per password (not per device) was found to break multi-device support while writing `DATABASE_SCHEMA.md`. Left as originally written below, with this note, so the record of when the flaw was found is preserved. See `DESIGN_SUMMARY.md` item 1.

# broauth — v0.1 Architecture & Implementation Plan

## Context

This is a greenfield, solo, open-source authentication project in Rust, intended to grow like Linux (small proven core first, community-scaled later). The original ask was "fix the cryptographic weaknesses (TOTP entropy, JWT alg confusion) that existing auth systems ship with." That scope was then expanded to an ambitious five-primitive architecture (OPAQUE, BBS, DPoP, FROST, ML-DSA), with an explicit, repeated instruction that nothing be accepted as true without independent verification.

This plan is the output of that verification work. Every claim below is tagged CONFIRMED (independently verified this session against a primary source), or DEFERRED (a real gap was found; the item is explicitly out of scope until resolved). Nothing is asserted as fact without a source behind it.

## Problem 1 — BBS selective disclosure: DEFERRED

**Finding:** The current IETF track is `draft-irtf-cfrg-bbs-signatures`, now at revision -10. The best-documented Rust implementation found, `trinsic-id/bbs`, explicitly targets revision **-03** — seven revisions behind current. Other libraries found (`mattrglobal/*`, based on the older, related-but-distinct "BBS+" academic scheme; `hyperledger/aries-framework-go`, targeting draft -00; `docknetwork/crypto`, version-compliance unstated) either target older drafts or don't state compliance with a specific current revision at all. No library confirms -07-or-later compliance via source/changelog.

**Resolution:** BBS selective disclosure is deferred out of v0.1. The fallback path is the one you offered: derive the device credential key directly from OPAQUE's `export_key` via HKDF, and issue a flat (non-selectively-disclosable) Ed25519-verifiable credential. Full claim set is presented on every use in v0.1 — no partial disclosure yet.

## Problem 2 — ML-DSA post-quantum signing: DEFERRED

**Finding:** Three Rust ML-DSA (FIPS 204) crates exist:
- `ml-dsa` (RustCrypto) — pre-1.0 (v0.1.0-rc.x), two real disclosed vulnerabilities: GHSA-5x2r-hc65-25f9 (a regression allowing invalid signatures with duplicate hint indices to verify — Medium severity) and RUSTSEC-2025-0144 (a timing side-channel in the decomposition step — the vulnerability class that leaks private key material).
- `libcrux-ml-dsa` (Cryspen) — marketed as formally verified; an independent third-party audit found 13 vulnerabilities that escaped that verification, including 2 actual FIPS 204 spec violations inside the verifier itself, plus a live GHSA advisory (GHSA-fhvh-vw7h-9xf3, AVX2 verification edge-case, fixed in 0.0.9+) and a public dispute over Cryspen's handling of the disclosure.
- `fips204` (integritychain) — implements the final FIPS 204 spec, constant-time by manual review + dudect statistical testing, no discovered advisory against it in this research.

**Resolution:** `fips204` has the clearly stronger relative security posture of the three, but the entire Rust ML-DSA ecosystem is pre-production (no crate here has a real third-party cryptographic audit). ML-DSA is deferred out of v0.1 entirely. `fips204` is the named candidate to re-evaluate once it (or a successor) has an independent audit and a stable 1.0 release.

## Problem 3 — Where FROST and (deferred) ML-DSA actually belong

**FROST → Option B: threshold server-side issuer signing.** The issuer's credential-signing key is split t-of-n via FROST (`frost-ed25519`, Zcash Foundation, NCC Group-assessed, used in production by Zcash itself) across separate signer processes. No single server process ever holds the reassembled issuer private key — issuing a credential requires t-of-n signers to complete FROST's two-round signing protocol. This is a pure backend/infrastructure hardening (matches your framing) and needs no new user-facing product surface, which is what makes it tractable for a solo v0.1 — unlike Option A (N-of-M *device* signing), which would require building multi-device enrollment, pairing, and approval UI before it did anything, which is far more product surface than one person should take on for a first milestone.

**ML-DSA → Option B: deferred**, consistent with Problem 2's finding. OPAQUE's `export_key` derives an Ed25519 device key for v0.1; ML-DSA gets swapped in as an *additional* outer-envelope signature (defense-in-depth alongside, not replacing, the FROST/Ed25519 issuer signature) once a crate in this space is actually audited and stable.

## Problem 4 — v0.1 scope

**v0.1 is: password authentication where the server never sees the password (OPAQUE), the resulting credential is signed by a threshold-split issuer key so no single compromised server can forge credentials (FROST), and every authenticated request is bound to a private key the client actually holds so a stolen token alone is useless (DPoP) — shipped as a CLI-testable Rust library with no web UI, no BBS, no ML-DSA, and no TOTP.** This is justified because it is the largest slice of the five-primitive vision where every included piece (OPAQUE, FROST, DPoP) has a real, currently-production-credible library behind it (unlike BBS/ML-DSA, both genuinely deferred by the research above), it solves one complete, real, end-to-end problem (password login with no password-database breach risk and no single-point-of-forgery issuer key) rather than being a set of disconnected library demos, and it is realistically buildable by one person in the side-project cadence you described. The original "hardened, structurally-alg-confusion-proof token verifier" design from the first research pass is preserved and reused here — it becomes the verifier for both DPoP proof JWTs and any issued access tokens, since DPoP doesn't inherently prevent alg confusion on its own, it needs exactly that hardened verification logic underneath it.

## Updated Protocol Flow (v0.1 — every included primitive now has a real role)

```
REGISTRATION:
  client:  opaque_registration_request(password) -> message1
  server:  opaque_registration_response(message1, server_setup) -> message2
  client:  opaque_registration_finish(message2, password) -> (record, export_key)
  server:  store(user_id, record)
  client:  derive_device_keypair(export_key)          -> (device_sk, device_pk)   [Ed25519, HKDF(export_key)]
  server:  (t-of-n FROST issuer signers)
             round1 = frost_signing_round1(issuer_key_share_i)   [per participating signer]
             round2 = frost_signing_round2(...)                  -> aggregated_signature
             credential = { device_pk, claims[], issued_at, expires_at }
             credential.issuer_signature = aggregated_signature   [over credential, via FROST/Ed25519]
  server -> client: credential

LOGIN:
  client:  opaque_login_start(password) -> ke1
  server:  opaque_login_response(ke1, record) -> ke2
  client:  opaque_login_finish(ke2, password) -> (ke3, session_key)
  server:  opaque_login_server_finish(ke3) -> confirm
  client:  generate_dpop_keypair()                     -> (dpop_sk, dpop_pk)   [ephemeral, per RFC 9449 -
                                                                                 distinct from the long-lived
                                                                                 device_pk above, by design]
  each request:
    client:  dpop_proof = sign_jwt({htm, htu, iat, jti}, dpop_sk)   [via the hardened token module - alg
                                                                      bound to key at construction, never
                                                                      read from the JWT header]
    server:  verify_dpop(dpop_proof, dpop_pk, expected_htm, expected_htu)
    server:  verify_credential(credential, frost_issuer_group_pubkey)  -> verified claims[]
```

No selective disclosure step in v0.1 (that's the deferred BBS piece) — the full claim set is presented and verified on every request.

## Crate architecture

```
broauth/
├── Cargo.toml
├── LICENSE-MIT / LICENSE-APACHE      (dual MIT/Apache-2.0, Rust ecosystem convention)
├── README.md, SECURITY.md, CONTRIBUTING.md
├── docs/                              (this directory)
└── crates/
    ├── broauth-token/    # hardened, structurally alg-confusion-proof JWT verifier
    │                        # (verifies DPoP proofs AND any issued access tokens)
    ├── broauth-opaque/   # thin wrapper over opaque-ke (registration/login)
    ├── broauth-frost/    # thin wrapper over frost-ed25519 (t-of-n issuer signing)
    └── broauth-cli/      # ties the above into a runnable end-to-end demo/test harness
```

Dependency choices (all independently verified this session, none assumed):
- `opaque-ke` — NCC Group-audited (2021), WhatsApp-sponsored, actively maintained.
- `frost-ed25519` / `frost-core` — Zcash Foundation, NCC Group-assessed (2023), production use in Zcash.
- `jsonwebtoken` (Keats), `rust_crypto` feature — for the hardened token module's underlying primitives; the hardening itself (no header-driven alg selection, closed key-type enum, no jku/x5u/kid-lookup paths) is this project's own design, not something the dependency provides.
- `ed25519-dalek` — for the client-side device keypair (a normal, non-threshold Ed25519 key, distinct from the server's FROST-shared issuer key).
- Prerequisite: Rust toolchain is **not currently installed** on this machine (`cargo`/`rustc` not found) — `rustup` install is step zero, verified via rustup.rs.

## What v0.2 and v0.3 add

**v0.2:** Revisit BBS selective disclosure once a library demonstrates confirmed compliance with the then-current `draft-irtf-cfrg-bbs-signatures` revision (or the draft reaches RFC status), replacing the flat Ed25519 credential with a real selectively-disclosable one.

**v0.3:** Revisit ML-DSA once `fips204` (or a successor) has a genuine third-party security audit and a stable 1.0 release, adding it as an additional outer-envelope signature for post-quantum defense-in-depth alongside (not replacing) the FROST/Ed25519 issuer signature.

## Verification plan for v0.1

- `attack_regressions.rs` in `broauth-token`: reproduce alg:none (and case variants), RS256→HS256 confusion (real keypair, assert the type system makes `HmacSecret::from(public_key)` not compile), kid path-traversal/injection, jku/x5u SSRF attempt (assert zero connections to a local test listener) — same regression-test approach as the original hardened-token research, now serving both DPoP and access-token verification.
- End-to-end integration test in `broauth-cli`: register(password) → login(password) → obtain FROST-signed credential → make a DPoP-bound request → verify — mirrors the exact flow above, run as a real test, not a demo script.
- `cargo test --workspace`, `cargo clippy -- -D warnings`, `cargo fuzz` on the token-header and DPoP-proof parsers, `cargo deny check` (licenses + RustSec advisories) in CI.

See `THREAT_MODEL.md`, `SYSTEM_ARCHITECTURE.md`, `DATABASE_SCHEMA.md`, `API_DESIGN.md`, `PROTOCOL_SPEC.md`, `SECURITY_REVIEW_CHECKLIST.md`, and `DESIGN_SUMMARY.md` for the full-system design produced alongside this document.
