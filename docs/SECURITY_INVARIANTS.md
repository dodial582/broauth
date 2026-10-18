# Security Invariants — Phase 2

Canonical, checkable list of properties this system's security depends on.
Each entry: the invariant, what enforces it, and how to check it still
holds. Produced alongside `docs/SECURITY_REVIEW.md` — read that file for
the full trace and attack analysis this list was distilled from. Future
phases and any external reviewer should be able to check this document
against current code/deployment without re-deriving it from scratch.

## Protocol-level invariants (code-enforced, verified by tests)

1. **No unauthenticated input reaches `claims` en route to a FROST
   signature except through `routes::register::claims_as_map`.**
   Enforced: `claims_as_map` rejects `role`/`admin_id`/`jkt` by key
   (and `role`'s value), and any NUL byte at any nesting depth.
   Check: `claims_authorization_tests.rs`,
   `coordinator_authz_adversarial_tests.rs`; re-grep
   `issue_credential(|issue_credential_with_lifetime(|build_id_token(`
   call sites on any future change (`docs/COORDINATOR_AUTHORIZATION_REVIEW.md`'s
   method) — this list is exhaustive today, not permanently.
2. **A FROST signer never inspects what it's asked to sign.** This is
   correct FROST design, not a gap — but it means **"signature is valid"
   and "artifact was authorized" are two separate claims, verified by two
   separate mechanisms** (`GroupPublicKey::verify` vs. invariant #1). Never
   treat a passing `verify_credential` as proof of authorization on its
   own.
   Check: `crates/broauth-signer/src/routes/sign.rs` — `round1`/`round2`
   perform bearer-auth + nonce/key-package checks only, no content
   inspection, by design.
3. **Authorization codes and DPoP `jti`s are consumed atomically** — a
   concurrent second use of either can never both succeed.
   Enforced: `authorization_codes::consume`'s single `UPDATE ... WHERE
   consumed_at IS NULL ... RETURNING`; `jti_replay::check_and_record`'s
   `INSERT ... ON CONFLICT DO NOTHING`.
   Check: source-verified (Phase 2).
   - `jti`: now tested under real concurrency.
     `tests/jti_replay_concurrency_tests.rs:13` sends 64 simultaneous
     presentations of one `jti` and requires exactly one to be admitted.
   - Authorization codes (2026-10-09): **still no concurrent test**. The
     claim rests on the single `UPDATE … WHERE consumed_at IS NULL …
     RETURNING` in `repository/authorization_codes.rs:70-71`.
4. **`claims` cannot change between validation and signing** — no
   TOCTOU window exists in credential issuance.
   Enforced: `issue_credential_with_lifetime` signs the same owned
   `claims` value `claims_as_map` just validated; no intervening
   re-fetch from a mutable store.
5. **Each signer authenticates the coordinator with its own,
   independent bearer token** — compromising one signer's token grants no
   access to another's HTTP API.
   Check: `docker-compose.yml` reads each `signerN` `SIGNER_BEARER_TOKEN`
   from its own variable (`BROAUTH_SIGNERn_BEARER_TOKEN`). Since
   `docs/DESIGN_DELTA.md` #185, `scripts/init-secrets.sh` generates each one
   independently (`openssl rand -hex 32`) into the gitignored `.env`. See also
   `frost_config.rs`'s per-signer `SignerConfig`.
6. **One compromised or byzantine signer cannot produce a valid group
   signature or corrupt a legitimate ceremony's result.**
   Check: `byzantine_signer_tests`,
   `a_single_signer_alone_cannot_produce_a_valid_signature`
   (`crates/broauth-frost/tests/correctness.rs`).
7. **The coordinator never holds a full FROST key share.**
   Check: `aggregate()` operates only on public commitments, public
   shares, and the public `PublicKeyPackage` (`credential.rs`).
8. **Every issued credential carries `expires_at` and is checked on
   every use; admin credentials are additionally checked against
   `admin_credential_revocations`.**
   A leaked admin credential **can** be revoked before natural expiry. The
   residual gap once named here is closed:
   - `POST /v1/admin/credentials/{admin_id}/revoke` (`routes/admin.rs:215`)
     writes the denylist.
   - `AdminSession` consults it on every request (`admin.rs:109`).
   - Tested by `admin_tests.rs:323`
     (`revoked_admin_credential_is_rejected_immediately_not_at_expiry`).
   - What remains: revocation needs another working admin credential, and
     the denylist is keyed by `admin_id`.
9. **Recovery cannot manufacture privileged authority** — it funnels
   through the same `claims_as_map` as registration, and successfully
   clears the recovered account's stale TOTP enrollment.
   Check: `recovery.rs` imports `claims_as_map` directly (no duplicate,
   no drift); `docs/INTERNAL_AUDIT.md` item 108.

9a. **Fixed 2026-08-31** (`docs/DESIGN_DELTA.md` #114): the access-token
    value presented alongside a DPoP proof now carries real authentication
    weight, closing the gap this invariant previously documented as open.
    `AuthenticatedSession` now requires `Authorization: DPoP <access_token>`,
    looks the session up *by that token's own value*
    (`SessionRepository::find_active_by_id`, not the prior purely-`jkt`-based
    lookup), and requires the proof's `ath` claim to equal
    `base64url(SHA-256(access_token))` for the *exact* token presented
    (RFC 9449 §4.3/§7.1). Live-verified against the real, redeployed
    container over real HTTP (`tests/dpop_negative_matrix_live_docker.rs`):
    a syntactically bogus or missing access-token string, a valid token
    with a missing or mismatched `ath`, and a valid token whose `ath`
    was computed for a *different* token all now correctly return `401`,
    alongside every other case in that file's 13-case matrix. Do not treat
    invariant #1 above ("no unauthenticated input reaches signing") as
    covering this — it doesn't; this was, and the fix remains, a separate,
    resource-server-side binding question, not a signing-authorization one.

## Deployment-level invariants (NOT code-enforced — operational requirements)

10. **`min_signers` (currently 2 of 3) signers' actual key-share material
    must never be jointly obtainable by one attacker.** This is the
    entire basis of the threshold guarantee — inherent to (t,n)
    threshold cryptography, unfixable by any code change. If violated,
    an attacker can produce a valid signature for **any** message,
    entirely offline, bypassing the coordinator and invariant #1
    completely.
    **Currently NOT demonstrated by the reference deployment**: `docker-compose.yml`
    runs all three signers on one Docker host, with all three
    `BROAUTH_AGE_IDENTITY` values (which decrypt each signer's
    at-rest key share) in one plaintext file on that host. Since
    `docs/DESIGN_DELTA.md` #185 that file is the gitignored `.env` written by
    `scripts/init-secrets.sh`, not `docker-compose.yml` itself, which now
    holds no secret values. Still one file, one host. This is an
    explicitly acceptable dev/test convenience — it is **not** a
    security-equivalent template for production. A real deployment
    **must** run each signer under a genuinely separate trust domain
    (separate host/account/region) with its AGE identity and bearer
    token provisioned independently (a secrets manager, not a shared
    file). See `docs/SECURITY_REVIEW.md` §3 for the full finding.
11. **A reverse proxy in front of `broauth-server` must be in
    `TRUSTED_PROXY_IPS` before its `X-Forwarded-For` is trusted for
    rate-limit bucketing.** Empty/unset by default (safe) — but an
    operator who *adds* a reverse proxy and forgets this setting
    reproduces the original global-bucket rate-limit bug one layer up
    (`docs/DESIGN_DELTA.md` item 111). ~~No live-proxy integration test
    exists yet to catch this operationally (Phase 1, area 19).~~ **Fixed
    and live-verified 2026-08-31**: a real nginx TLS-terminating reverse
    proxy (`docker-compose.proxy.yml`, `docs/OPERATIONS.md`'s "Deploying
    behind a reverse proxy" section) proved this both ways — untrusted
    direct access spoofing `X-Forwarded-For` is ignored (bucketed by real
    peer), and spoofing it *through* the trusted proxy is also ineffective
    because the reference nginx config overwrites the header with its own
    observed `$remote_addr` rather than appending to whatever the client
    sent. `docs/DESIGN_DELTA.md` item 117.
    *Verification status, 2026-10-09:*
    - The resolution logic is tested in CI: `rate_limit.rs`'s unit test
      `untrusted_peer_forwarded_header_is_ignored`, and the router-level
      `trusted_proxy_forwarded_clients_get_independent_buckets_through_the_real_stack`.
    - The live-nginx half ("proved this both ways") names no run, commit or
      test, so it is **UNVERIFIED**. CI never brings the proxy overlay up.
    **Extended 2026-10-09 (`docs/DESIGN_DELTA.md` item 187):** the
    invariant is now two settings that travel together.
    `TRUSTED_PROXY_IPS` (addresses or CIDRs, narrowest range holding only
    proxies) decides *whether* `X-Forwarded-For` is read;
    `TRUSTED_PROXY_HOPS` (required whenever proxies are trusted) decides
    *which* entry is the client - counted from the right, with the entries
    between the client and the coordinator required to be trusted. The
    server refuses to start on a malformed, empty, `/0` or host-bits
    network, on proxies without a hop count, and on a hop count without
    proxies. Residual, not closable in code: anything inside a trusted
    range that can reach `broauth-server` directly is itself a trusted
    peer and can choose its own bucket; only network isolation closes it.
12. **Signer network exposure must be restricted at the network layer**
    (private network, mTLS, or a reverse proxy) — `BearerAuth` is
    explicitly documented as not a substitute for this
    (`crates/broauth-signer/src/auth.rs`'s own doc comment). Not
    independently verified this phase for any real (non-compose)
    deployment topology — UNKNOWN.

## How to use this document

Before claiming any release-gate PASS in Phase 12 that touches FROST,
authorization, claim provenance, or DPoP, check the relevant invariant(s)
above still hold against current code — don't just check this file still
exists. Update this list (don't just append to `docs/SECURITY_REVIEW.md`)
whenever a phase changes what's true about any invariant here.
