# Security Review Checklist

Every item here must have a written answer before any code from this design is reviewed or released. Answers reference the other design documents rather than repeating them, to keep one source of truth per fact.

## Cryptographic primitive choices

- **OPAQUE (RFC 9807):** chosen for password authentication with server-compromise resistance (Threat Model #1). Security level: whatever `opaque-ke`'s configured ciphersuite provides (NCC Group-audited implementation, per `ARCHITECTURE_DECISION.md`) — the exact ciphersuite parameters are an implementation-time decision against that crate's actual API, not asserted here.
- **FROST-Ed25519 (RFC 9591):** chosen for threshold issuer signing (Threat Model #8). Security level: standard Ed25519 (128-bit), threshold t-of-n reduces single-point-of-compromise risk, does not change the underlying signature's cryptographic strength.
- **DPoP (RFC 9449):** chosen for sender-constrained tokens (Threat Model #4). Not itself a cryptographic primitive choice so much as a protocol pattern; underlying signature algorithm for DPoP proofs is an implementation-time decision (commonly ES256/P-256 in existing DPoP deployments, per the earlier research — not fixed here without checking what the hardened token module's `BoundKey` enum will actually support first).
- **BBS, ML-DSA:** explicitly not chosen for v0.1 — see `ARCHITECTURE_DECISION.md` Problems 1–2. Listed here so their absence is a documented decision, not a silent gap.
- **Justification standard applied throughout:** every primitive above was chosen only after independently verifying (a) the RFC/spec number actually exists and says what it's claimed to say, and (b) a real, currently-maintained library implements it — see the verification ledger in the original research. No primitive in this system was chosen on the basis of its name sounding authoritative.

## Key management

| Key | Generated | Stored | Rotated | Destroyed |
|---|---|---|---|---|
| OPAQUE server setup | once, at deployment | server-side secret store (mechanism not fixed — implementation-time decision) | not designed here — OPAQUE server-setup rotation is a real operational question deferred to `broauth-server` implementation | on deprecation of the deployment, not designed further |
| FROST issuer key shards | once per `key_version`, distributed via FROST's own DKG (distributed key generation) or a trusted dealer (choice not fixed here) | one shard per signer, in that signer's own isolated store — see the corrected `threshold_key_shards` design in `DATABASE_SCHEMA.md` | new `key_version` generated and distributed on rotation; old versions retained read-only for verifying already-issued, not-yet-expired credentials | old shard destroyed by each signer independently once no unexpired credential references its `key_version` |
| Device Ed25519 key | client-side, at enrollment, via `HKDF(export_key ‖ device_local_seed)` | on-device only — server never sees `device_sk`, only `device_pk` | not designed — a device re-enrolling would mint a new key/credential rather than "rotate" this one | on device loss/revocation, the corresponding `device_keys` row is revoked server-side; the key itself is only actually destroyed if the device is wiped, which this system cannot enforce (Threat Model #10) |
| DPoP keypair | client-side, fresh per session | on-device, ephemeral | implicitly, by generating a new one per session | discarded at session end (client-side responsibility, not server-enforceable) |

## Input validation

Every external input and its rejection behavior:
- `opaque_message1/2/3`: must deserialize per `opaque-ke`'s own format; malformed input → `400 malformed_opaque_message`, no partial processing.
- `device_pk`: must be exactly 32 bytes and a valid Ed25519 public key encoding; invalid → `400`.
- `dpop_proof`: must be a well-formed JWS the hardened token module accepts (bound algorithm, no header-driven selection); malformed/algorithm-mismatched → `401`, using the same generic code as any other DPoP verification failure, not a distinct "malformed" signal that would help an attacker distinguish "your proof was almost right" from "completely wrong."
- `claims` (JSONB, arbitrary application-defined map): size-limited (a specific byte cap is an implementation-time tuning decision, not fixed here) to prevent a single credential becoming a storage/DoS vector.
- All UUIDs in path/body params: validated as well-formed UUIDs before any database lookup, rejecting malformed input with `400` before it ever reaches a query — this is also the structural defense against the `kid`-style injection class from Threat Model #5, applied consistently to every identifier in this API, not just token `kid` values.

## Timing attacks

- OPAQUE and FROST's constant-time guarantees are inherited from `opaque-ke`/`frost-ed25519` (both real, maintained, audited-or-assessed libraries per the research) — this project does not re-implement any of that arithmetic itself.
- Any direct byte comparison this project's own code performs (e.g., comparing a presented `dpop_jkt` against a stored one, or any MAC/signature-adjacent comparison in the hardened token module) must use a constant-time comparison (`subtle` crate, already selected in the original core-crate research) rather than `==`.
- ML-DSA is deferred specifically in part *because* of a real timing side-channel found in the leading candidate crate (RUSTSEC-2025-0144, per `ARCHITECTURE_DECISION.md`) — this checklist item is not hypothetical, it already changed a real design decision once.

## Error handling — what each error type reveals

Fully specified in `PROTOCOL_SPEC.md`'s "Error protocol" section; summarized here: authentication failures are generic by default, with the single disclosed, deliberate exception of account-lockout status (tradeoff stated explicitly there, not hidden). Post-authentication errors (device/credential/admin) may be specific, since no not-yet-authenticated attacker benefits from that detail.

## Dependency audit

- `cargo-deny check` (licenses + RustSec advisories) in CI, already specified in the core-crate verification plan.
- `Cargo.lock` committed and pinned.
- Every dependency named in this design (`opaque-ke`, `frost-ed25519`/`frost-core`, `jsonwebtoken`, `ed25519-dalek`) was checked this session against its actual audit/vulnerability history before being chosen — not assumed safe by reputation. `fips204`, `libcrux-ml-dsa`, and RustCrypto `ml-dsa` were all checked and explicitly *not* chosen, with the specific advisories that ruled two of them out documented in `ARCHITECTURE_DECISION.md`.
- New dependencies added after this point should be held to the same standard: check RUSTSEC/GHSA history and real maintenance activity before adding, not after.

## Authentication bypass scenarios (enumerated, not asserted safe by association)

1. **Attacker skips OPAQUE, sends a forged `opaque_message3` directly to `/v1/auth/login/finish`.** Defeated by OPAQUE's own AKE security (RFC 9807) — the message can't be forged without the password or a break in the underlying group/OPRF, which this project doesn't implement itself and inherits from `opaque-ke`.
2. **Attacker replays a captured, valid `opaque_message3`.** OPAQUE's protocol design (per RFC 9807) ties each message to the specific in-progress exchange (`login_id`/session state) — a replayed message against a *new* `login_id` doesn't correspond to that exchange's transcript and fails.
3. **Attacker presents a stolen access token without the matching DPoP key.** Defeated by DPoP (Threat Model #4) — the request-level `dpop_proof` requires the private key, not just the token.
4. **Attacker forges a credential's `issuer_signature`.** Requires breaking FROST-Ed25519 or compromising ≥t signers (Threat Model #8) — not achievable by compromising fewer than t, by construction.
5. **Attacker exploits JWT alg confusion on any token in this system.** Structurally defeated by the hardened token module (Threat Model #5) — enumerated here again because "authentication bypass via token forgery" is exactly what alg confusion historically achieves against systems that don't have this specific structural defense.
6. **Attacker brute-forces the FROST signer group by targeting fewer than t signers.** Does not succeed by FROST's own security property — but see Threat Model #8's stated residual risk if an attacker can reach ≥t signers simultaneously (e.g., inadequate operational separation between signers).
7. **Attacker exploits the admin API to escalate privilege.** Depends entirely on the not-yet-designed admin-credential mechanism (`SYSTEM_ARCHITECTURE.md` flags this as an open decision) — this is a genuine open risk until that mechanism is actually designed, not resolved by anything in this checklist.

## Denial of service

- **DoS-able endpoints:** `/v1/auth/register/start`, `/v1/auth/register/finish`, `/v1/auth/login/start`, `/v1/auth/login/finish` — pre-authentication, unauthenticated, computationally nontrivial (OPAQUE/OPRF operations are not free). Rate limits proposed in `API_DESIGN.md` (10/minute per IP) are a reasoned starting point specifically because these are the highest-risk endpoints, not a uniform default applied everywhere.
- **FROST signing itself is a DoS surface:** if credential issuance requires t-of-n signers to be reachable and responsive, an attacker who can degrade even `n - t + 1` signers' availability can block all new credential issuance (Threat Model / `SYSTEM_ARCHITECTURE.md` failure-mode table already states this plainly for KMS).
- **`claims` payload size limiting** (input validation section above) exists specifically to prevent a single request from becoming a storage/processing amplification vector.

## Logging

- **What is logged:** `audit_log` entries for every authentication event (see `DATABASE_SCHEMA.md`) — event type, subject, actor, timestamp, structured details.
- **What must never be logged:** the OPAQUE password itself (never available server-side to log in the first place, by construction — this is the point of OPAQUE), any device or DPoP *private* key material, the raw `opaque_envelope`/registration record in plaintext application logs (it may be legitimately stored in the `users` table per the schema, but should not additionally be duplicated into general-purpose logging output where retention/access controls are weaker).
- **Retention:** explicitly not fixed as a specific duration — see `DATABASE_SCHEMA.md`'s `audit_log` retention note; this is an operator compliance decision, not an engineering constant.
