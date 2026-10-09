# Threat Model

This document defines exactly what broauth protects against, by which mechanism, and what residual risk remains. It covers the full system vision (v0.1 core through the later server/federation phases), with each item labeled by which phase actually delivers the mitigation. Nothing here claims coverage a component doesn't actually provide.

Primitives referenced: OPAQUE (RFC 9807, password-authenticated key exchange), FROST (RFC 9591, threshold Schnorr/Ed25519 signatures), DPoP (RFC 9449, sender-constrained tokens), and a hardened token verifier (this project's own design, not a spec). BBS selective disclosure and ML-DSA post-quantum signing are **deferred** — see `ARCHITECTURE_DECISION.md` — and are not assumed anywhere below; where they would help, that is noted as a v0.2/v0.3 gap, not a v0.1 claim.

## 1. Server database breach

**Attack:** Attacker obtains a full copy of the auth database.
**Defeated by:** OPAQUE (v0.1). The stored record is not password-equivalent — RFC 9807 explicitly designs OPAQUE for "security against pre-computation attacks upon server compromise." A leaked record does not let the attacker directly authenticate or run an offline dictionary attack against it the way a leaked password hash would.
**Residual risk:** Claims and credential metadata in the breach are still exposed in plaintext (see `DATABASE_SCHEMA.md` for exactly what's stored). If the breach also reaches ≥t FROST signer nodes, issuer forgery becomes possible (see #8). Device public keys and audit logs are also exposed — not secret material, but a privacy/correlation concern.

## 2. TLS interception / man-in-the-middle

**Attack:** Attacker intercepts the network connection between client and server.
**Defeated by:** OPAQUE (v0.1). The password-derived key exchange is secure even over a fully untrusted channel — TLS compromise alone does not expose the password or allow authentication.
**Residual risk:** Claims/credential contents in transit still rely on TLS for confidentiality — OPAQUE only protects the AKE itself, not arbitrary payload data sent alongside it. TLS is still mandatory infrastructure, not optional because of OPAQUE.

## 3. Phishing / real-time credential relay (adversary-in-the-middle)

**Attack:** A phishing proxy relays live authentication traffic between the victim and the real server in real time.
**Defeated by:** Nothing in v0.1, stated plainly. DPoP protects tokens *after* login from replay/relay — it does not protect the OPAQUE exchange itself from a live relay proxy that simply forwards the AKE messages both ways. This is a real, currently-unsolved gap in this design, not glossed over.
**Residual risk:** Full — a sufficiently well-built real-time phishing proxy can still relay a live OPAQUE session today. Mitigating this class (e.g., channel binding of the OPAQUE session to a specific TLS connection) is an open design question for a later version, not solved here.

## 4. Session/access token theft after login

**Attack:** Attacker steals a bearer token (log exposure, XSS, network capture) and replays it.
**Defeated by:** DPoP (v0.1). Every token is bound to a private key the legitimate client holds; a stolen token alone is unusable without also stealing the matching private key.
**Residual risk:** If the attacker also compromises the device holding the DPoP private key, this protection is void (see #10).

## 5. JWT algorithm confusion (alg:none, RS256→HS256, kid/jku/x5u injection)

**Attack:** Forging a validly-verifying token by exploiting algorithm/key-selection logic that trusts the token header.
**Defeated by:** The hardened token module (v0.1, this project's own design). Verification key and algorithm are bound together at registration time in a closed enum (`BoundKey`); there is no code path where the token header's `alg`, `kid`, `jku`, or `x5u` fields drive a security decision. This is structural (type-system-enforced), not a runtime allowlist that could be misconfigured.
**Residual risk:** Only within this project's own verifier — any adapter that later bridges to legacy JWT-consuming systems (e.g., a v0.2+ OIDC bridge) must not reintroduce header-driven algorithm selection at that boundary. Flagged as a design constraint for that future phase.

## 6. Replay attack on authentication protocol messages

**Attack:** Capturing and replaying a DPoP proof, OPAQUE message, or credential presentation.
**Defeated by:** DPoP proofs carry `iat`+`jti`; v0.1 requires a mandatory server-side `jti` replay cache (same non-optional pattern as the mandatory TOTP replay cache from the original research — an implementation requirement, not a nice-to-have). OPAQUE's own AKE (RFC 9807) has inherent replay protection in its message design.
**Residual risk:** ~~The replay cache is only correct for a single-instance deployment in v0.1; a multi-instance deployment needs a shared backend (Redis, etc.) behind the same interface — explicitly an integrator's job, not solved by the core library.~~ **SUPERSEDED — this is no longer true and had become the basis for a false UNKNOWN elsewhere.** The in-process `JtiReplayCache` was replaced by `repository::jti_replay::JtiReplayRepository`, an `INSERT ... ON CONFLICT DO NOTHING` against the `dpop_jti_replay` table, so replay state is shared by every instance on the same database — no Redis and no integrator work required. Verified live against two separate coordinator containers behind one Postgres, in both directions, with a control proving the counter used as evidence is replay-specific (`tests/cross_instance_live_tests.rs`; DESIGN_DELTA item 141). Rows are pruned to the proof-validity window by `prune.rs`, which destroys no replay protection because an older proof already fails the freshness check. What remains genuinely untested for multi-instance is the surrounding deployment (load balancer, TLS termination, session affinity, rolling upgrade), not this cache.

## 7. Brute force on passwords

**Attack:** Guessing passwords via repeated attempts.
**Defeated by:** OPAQUE (v0.1) turns this into an *online-only* attack against the live server (there is no offline hash to attack), which the server can then rate-limit. The rate limiter is the bound: 5 login attempts per 60 s per client address, plus a global service bucket (`rate_limit.rs`). The failed-login account lock is **not** one: under RL-003 Policy A it never blocks an attempt, and its exposure is "the same as a system with no lockout at all" (`docs/RATE_LIMITING_DECISIONS.md` §4). This is materially stronger than any password-hashing scheme, which is always vulnerable to offline attack if the hash/salt ever leaks.
**Residual risk:** Server-side rate-limiting/lockout is still a required implementation detail, not automatic from OPAQUE alone — v0.1's `broauth-opaque` wrapper must enforce it explicitly (mirrors the mandatory `AttemptLimiter` pattern from the TOTP design).

## 8. Insider threat / malicious server operator

**Attack:** A server operator (or their compromised credentials) attempts to forge credentials or impersonate users.
**Defeated by:** FROST (v0.1). The issuer signing key is split t-of-n across independent signer processes; no single operator or compromised server holds a complete key. ~~Forging a credential requires t-of-n signers to cooperate.~~ **Corrected 2026-09-22 (DESIGN_DELTA #175): this defeats key *theft*, not coordinator *misuse*.** Signers authenticate the coordinator (bearer token) and then sign whatever signing package it sends, without inspecting the message (`crates/broauth-signer/src/routes/sign.rs::round2`). So an attacker who controls the coordinator - or holds its `signers.json` bearer tokens - can have any credential or ID token threshold-signed: the signers' "cooperation" is automatic. `bin/admin-setup.rs` is a legitimate instance of exactly that: it mints a `role: "admin"` credential with nothing but local access to the signer credentials. Whether signers should independently authorize what they sign is an open design question for the FROST review; until it is answered, coordinator compromise must be treated as token-minting capability.
**Residual risk, stated plainly:** A malicious operator can still refuse service, tamper with non-cryptographic metadata, or read plaintext data they're able to access. If an attacker compromises ≥t signer nodes simultaneously (e.g., all hosted by the same operator without real organizational separation), forgery is still possible — FROST raises the bar, it does not make a single-operator deployment immune to that operator.

## 9. Quantum adversary ("harvest now, decrypt later")

**Attack:** An adversary records today's traffic/signatures now, to break them once a cryptographically relevant quantum computer exists.
**Defeated by:** Nothing in v0.1 — stated as an explicit, honest non-goal. Ed25519 and FROST-Ed25519 signatures are classical and not quantum-resistant.
**Residual risk:** Full, until v0.2/v0.3. ML-DSA (FIPS 204) is the named future mitigation, deferred per `ARCHITECTURE_DECISION.md` until a Rust implementation has a real third-party audit and stable release — not added prematurely just to check this box.

## 10. Compromised client device

**Attack:** Attacker gains code execution or root on the user's device.
**Defeated by:** Nothing structurally — this is an inherent limit of any client-held-private-key scheme (the same framing WebAuthn/passkeys use industry-wide: a fully compromised device can use whatever keys live on it). Not a v0.1 gap specifically; a fundamental property of this entire class of design.
**Residual risk:** Full, by design. Hardware-backed key storage (secure enclave / TPM binding) is a legitimate future mitigation for a client SDK phase, not part of v0.1's scope.

## 11. Malicious AI agent impersonating a user

**Attack:** An AI agent acting on a user's behalf exceeds its intended authority or is itself compromised/malicious.
**Defeated by:** Nothing. **Not addressed in v0.1 at all** — there is no delegation or agent-provenance mechanism in this design. This is flagged honestly as an unscoped, open research question rather than claimed as covered by any of the five primitives; none of OPAQUE/FROST/DPoP/BBS/ML-DSA inherently solves agent delegation just by being present.
**Residual risk:** Full. If this becomes an actual goal for a future version, it needs its own dedicated design (e.g., a capability/delegation-token model), not an assumption that it falls out of the existing primitives.

## 12. Supply chain attack on this project's own dependencies

**Attack:** A malicious or compromised version of a dependency (`opaque-ke`, `frost-ed25519`, `jsonwebtoken`, etc.) is pulled into the build.
**Defeated by:** `cargo-deny check` against the RustSec advisory database in CI (already in the v0.1 verification plan), plus `Cargo.lock` pinning of exact dependency versions.
**Residual risk:** This detects *known* advisories; it does not prevent a novel/undisclosed supply-chain compromise. Reproducible builds and dependency review on version bumps are good practice but not implemented as tooling in v0.1.

## 13. Compromise of an account's recovery secret

**Attack:** Attacker obtains a user's independently-registered recovery secret (`recovery_secrets`, `docs/NEXT_PHASE_PLAN.md` Phase 2).
**Defeated by:** Nothing structurally prevents this — a stolen recovery secret is, by design, equivalent to knowing the password: it lets the holder complete `POST /v1/auth/recovery/redeem` and obtain a fresh credential. This is an accepted, honest tradeoff (`docs/NEXT_PHASE_PLAN.md` Question 1's primary-source finding, matching WhatsApp's and Apple's own recovery designs): a second front door has to be *something*, and this system is deliberately not weaker than the password path it stands in for — the secret is high-entropy (256 bits, server-generated) and rate-limited (`RecoverySecretRepository::record_failed_attempt`).
**Residual risk:** `MAX_RECOVERY_ATTEMPTS` (5) bounds online guessing; there is no offline attack surface since only a SHA-256 hash is stored (`docs/DESIGN_DELTA.md`'s recovery-secret entry explains why a fast hash, not Argon2, is the correct choice here — the same reasoning `oauth_clients.client_secret_hash` already established). Once permanently locked (5 failed attempts), the account's recovery path is honestly, irreversibly dead — matching #1's OPAQUE guarantee that the server never has a "reset" lever to pull, extended to this second credential. A user who loses both the password and the recovery secret loses the account; this is the accepted tradeoff, not a bug.

**Update, 2026-09-13:** two corrections to the entry above, both from the code. (1) The secret is now **single-use**: a successful redeem deletes it in the same transaction that persists the new credential (`routes::recovery::redeem`, a `DELETE ... WHERE user_id = $1 AND secret_hash = $2 RETURNING id` as that transaction's first write). A stolen secret is therefore worthless once the real owner has used it, and two concurrent redeems of one secret can no longer both mint a credential (`recovery_tests.rs::concurrent_redeems_of_one_secret_yield_exactly_one_credential` forces that interleaving). After recovering, the user registers a fresh secret. (2) "Once permanently locked ... irreversibly dead" is stale: the lock has been time-boxed since RL-003 (`LOCKOUT_DURATION_SECONDS` = 900 in `repository::recovery_secrets`), and the secret is verified before the lock is consulted, so the true holder always succeeds.

## 14. Compromise of an admin credential or its matching private key

**Attack:** Attacker obtains the FROST-signed admin `Credential` (`bin/admin-setup.rs`, `docs/NEXT_PHASE_PLAN.md` Phase 3) or its matching Ed25519 private key.
**Defeated by:** `admin::AdminSession` requires *both* — the credential alone (without the private key) cannot construct a valid, fresh DPoP proof whose `jkt` matches the credential's own `claims["jkt"]`; the private key alone (without the credential) has nothing to authenticate. Compromising only one of the two files `admin-setup` writes is not sufficient.
**Residual risk, stated plainly:** Compromising *both* files together (e.g., an operator's entire secrets directory) grants full admin capability — list every account, disable any account — for up to the credential's `ADMIN_CREDENTIAL_LIFETIME_SECONDS` (30 days). *Updated 2026-10-09:* a leaked admin credential **can** now be revoked before its natural expiry. The gap this entry used to name is closed by exactly the remedy it proposed:
- `POST /v1/admin/credentials/{admin_id}/revoke` (`routes/admin.rs:215`) writes `admin_credential_revocations`.
- `AdminSession` checks that table on every request (`admin.rs:109`).
- Test: `admin_tests.rs:323`.

What remains: revoking needs another working admin credential. (OAuth client secrets, by contrast, can be neither revoked nor rotated. No route or table operation deletes, disables or updates a client.)

## 15. TOTP secret compromise or second-factor bypass

**Attack:** Attacker obtains a user's TOTP secret, or attempts to log in without ever supplying a valid code.
**Defeated by:** The raw secret is never stored in plaintext — `secret_ciphertext` is real age ciphertext, encrypted to this coordinator's own `at_rest_identity` public key (`docs/OPERATIONS.md`'s established pattern, applied to a third kind of secret). `routes::login::login_finish` checks for an enrolled TOTP secret *unconditionally* after OPAQUE succeeds — there is no code path that reaches session creation for an enrolled account without a verified code (`ServerError::TotpRequired` if none is presented). The mandatory replay cache (`TotpSecretRepository::try_claim_step`, matching the "non-optional pattern" `docs/THREAT_MODEL.md` #6 already required before this phase existed) prevents the same captured code being reused within its validity window.
**Residual risk:** Compromising the coordinator's `at_rest_identity` decrypts every enrolled user's TOTP secret at once — the same blast radius #1's OPAQUE config and every signer's `KeyPackage` already carry, not a new category of exposure. TOTP enrollment itself requires only an existing `AuthenticatedSession` with no re-confirmation step (`docs/DESIGN_DELTA.md`'s TOTP entry) — an attacker who has already compromised a session (e.g., via a stolen DPoP key) can enroll *their own* TOTP secret on the victim's account, which does not weaken the victim's own login but would let the attacker complete future logins as a "second factor" alongside a password they'd still need to separately know; this is the same class of residual risk #10 (compromised client device) already names, not a new one this phase introduces. No account-recovery-contact-style social recovery exists for a lost authenticator app in this phase — a user who loses their TOTP device and has no recovery secret (#13) registered has no way back in, an honest limitation named here rather than smoothed over.

## Explicit non-goals (stated once, referenced everywhere else)

- Full device-compromise resistance (see #10).
- Real-time login-phishing-relay resistance (see #3).
- Post-quantum security (see #9) — until v0.3 at the earliest, and only if the ML-DSA ecosystem matures.
- AI-agent delegation (see #11) — entirely unscoped.
- Resistance to a malicious operator who controls ≥t FROST signers simultaneously (see #8) — threshold reduces this risk, does not eliminate it.
- ~~Anything requiring a running network service — v0.1 is a library + CLI test harness.~~ *Corrected 2026-10-09:* no longer true of this repository. `broauth-server` is a running HTTP service: OPAQUE login, the OIDC provider, introspection and the revocation feed. The `broauth-signer` processes are separate services. Both have shipped since v1.0.0-RC1. The server-side entries above (#14, #15 and others) describe that real service. (`docs/PRODUCTION_CONTRACT.md` flagged this drift; it is fixed here.)
