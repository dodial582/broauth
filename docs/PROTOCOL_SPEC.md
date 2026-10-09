# Protocol Specification

**Status, 2026-10-09: this is the pre-implementation specification, and parts of it do not match the shipped server.** Where implementation departed from it is recorded in `docs/DESIGN_DELTA.md` (whose title says exactly that), not here.
- **Endpoints:** the shipped HTTP surface is the route table in `crates/broauth-server/src/routes/mod.rs`. `POST /v1/token` and `POST /v1/token/refresh` in the state machine below do not exist. Tokens are issued by `POST /v1/oidc/token` (`authorization_code` and `refresh_token` grants), and `POST /v1/token/revoke` revokes the presented session.
- **DPoP:** a proof sent with an access token must also carry `ath` (see "Login" below).

Read this document for the message design. Read the code and `docs/DESIGN_DELTA.md` for what a compatible client must actually send.

Precise enough for a second implementer to build a compatible client, for the v0.1 primitive set (OPAQUE + FROST + DPoP + Ed25519 device credentials). BBS and ML-DSA fields do not appear here — they're deferred, and specifying wire formats for a mechanism that doesn't exist yet would be fabrication, not specification.

**Correction carried in from `DATABASE_SCHEMA.md`:** the device-key derivation below uses `device_local_seed`, not the single-key `HKDF(export_key)` form originally written in `ARCHITECTURE_DECISION.md` — that document is superseded by this one on this specific point.

## Messages exchanged

### Registration

| # | Sender→Receiver | Message | Fields | Spec basis |
|---|---|---|---|---|
| 1 | client→server | `opaque_message1` | OPAQUE registration request (opaque bytes per `opaque-ke`'s wire format) | RFC 9807 §3.2 (registration flow) |
| 2 | server→client | `opaque_message2` | OPAQUE registration response | RFC 9807 §3.2 |
| 3 | client→server | `opaque_message3` | OPAQUE registration finalization | RFC 9807 §3.2 |
| — | client (local) | `export_key` | derived by the client from the completed OPAQUE exchange, never transmitted | RFC 9807 (export_key is a protocol output, not a wire message) |
| — | client (local) | `device_local_seed` | 32 random bytes, generated locally by this device, stored locally, never transmitted | this project's own design — not part of RFC 9807 |
| — | client (local) | `device_sk`, `device_pk` | `device_sk = Ed25519_seed(HKDF-Expand(HKDF-Extract(salt=none, ikm=export_key ‖ device_local_seed), info="broauth-device-key-v1", 32))` | HKDF: RFC 5869. Ed25519: RFC 8032. Combination is this project's own design. |
| 4 | client→server | `device_pk` | 32 bytes, sent alongside `opaque_message3` per `POST /v1/auth/register/finish` | — |
| 5 | server (t-of-n)→server | FROST round 1 | commitment per participating signer | RFC 9591 §5.1 |
| 6 | server (t-of-n)→server | FROST round 2 | signature share per participating signer, aggregated | RFC 9591 §5.2 |
| 7 | server→client | `credential` | see CDDL below | this project's own design; signature algorithm per RFC 9591 (FROST-Ed25519 ciphersuite) |

### Login

| # | Sender→Receiver | Message | Fields | Spec basis |
|---|---|---|---|---|
| 1 | client→server | `opaque_message1` | OPAQUE login (KE1) | RFC 9807 §3.3 |
| 2 | server→client | `opaque_message2` | OPAQUE login response (KE2) | RFC 9807 §3.3 |
| 3 | client→server | `opaque_message3` | OPAQUE login finalization (KE3) | RFC 9807 §3.3 |
| — | client (local) | `session_key` | protocol output of the completed AKE | RFC 9807 |
| — | client (local) | `dpop_sk`, `dpop_pk` | freshly generated per session — **not** derived from `session_key** (see binding note below) | RFC 9449 §4 |
| per request | client→server | `dpop_proof` | compact JWS: header `{"typ":"dpop+jwt","alg":<bound-at-key-creation>,"jwk":<dpop_pk>}`, payload `{"htm","htu","iat","jti"}`, plus `"ath"` = base64url(SHA-256(access_token)) whenever the request also carries `Authorization: DPoP <access_token>`. The server refuses a mismatched or missing `ath` (`crates/broauth-server/src/dpop.rs:159-172`). | RFC 9449 §4.2 and §4.3, signed/verified via this project's hardened token module (§ below) |

**Binding note (unchanged from the earlier addendum, restated for completeness):** the DPoP keypair is deliberately *not* derived from the OPAQUE `session_key`. RFC 9449's own model binds a token to a key the client currently holds, independent of how that client originally authenticated — deriving it from the login transcript would be a non-standard deviation, not an improvement, and should not be "corrected" into a derivation by a future contributor who assumes it was an oversight.

## Credential structure (CDDL)

```cddl
credential = {
    device_pk:        bytes .size 32,
    suite_id:          tstr,                 ; e.g. "ed25519-frost-v1"
    claims:            { * tstr => any },
    issuer_key_version: uint,
    issued_at:          uint,                 ; unix seconds
    expires_at:         uint,                 ; unix seconds
    issuer_signature:   bytes .size 64,
}
```

Encoding (CBOR vs. another format) is an implementation-time decision against the actual serialization ergonomics of `opaque-ke`/`frost-ed25519`'s Rust types — not fixed here without having read that code first, consistent with this project's standing rule against asserting unverified implementation details.

**What the server signs:** the CBOR-canonical encoding of every field above except `issuer_signature` itself, via the t-of-n FROST-Ed25519 group signature.
**What the client/any verifier checks:** `issuer_signature` against the FROST group public key (never against any individual signer's key — verification cannot distinguish "1 signer colluding" from "t signers cooperating" by design, that's the point of the threshold scheme).

## Hardened token module (governs both DPoP proof and any future access-token verification)

Per the original research: `BoundKey` is a closed enum (no "none"/unsecured variant); the verifying algorithm is bound to a specific key at construction time, never read from an incoming token's header; `kid` (if used for multi-key lookup) only ever indexes a closed, pre-registered map, never a filesystem/DB/URL path; no code path reads `jku`/`x5u` at all. Full design and the attack-regression test list are in `ARCHITECTURE_DECISION.md` / the original hardened-token research — not re-derived here to avoid the two documents drifting apart.

## Authentication session state machine

```
States:  INIT, OPAQUE_STARTED, AUTHENTICATED, TOKEN_ISSUED, EXPIRED, REVOKED

INIT            --opaque_message1 sent-->        OPAQUE_STARTED
OPAQUE_STARTED  --opaque_message3 verified-->     AUTHENTICATED
AUTHENTICATED   --POST /v1/token succeeds-->       TOKEN_ISSUED
TOKEN_ISSUED    --POST /v1/token/refresh-->        TOKEN_ISSUED   (self-loop, new token)
TOKEN_ISSUED    --natural expiry-->                EXPIRED
TOKEN_ISSUED    --POST /v1/token/revoke,
                  or a revocation_events row
                  naming this session/device-->    REVOKED
AUTHENTICATED   --session expires before
                  a token is ever requested-->      EXPIRED
```

**Invalid transitions:** any message received while in a state that doesn't expect it (e.g. `opaque_message3` arriving for a `login_id` already in `AUTHENTICATED`, or a `/v1/token` call against a `session_id` in `EXPIRED`/`REVOKED`) is rejected with `401` and the same generic error code used for ordinary authentication failure (see error protocol) — the state machine's internal detail is never leaked to the caller as a distinct error type, since doing so would hand an attacker a probe for session lifecycle state.

## Error protocol

- **Encoding:** structured JSON, `{ "error_code": "...", "message": "..." }` — same shape defined once in `API_DESIGN.md`, not redefined here.
- **What must stay generic:** any failure during login (`opaque_message1`/`opaque_message3` rejected, unknown identity, wrong password) collapses to a single `authentication_failed` code and message. The failed-login lock is not a cause of failure: no login path reads `users.locked_until` (RL-003 Policy A, `docs/RATE_LIMITING_DECISIONS.md` §4).
- **`423 account_locked` is retired** (revision 2026-08-31, `docs/RATE_LIMITING_DECISIONS.md` §4, user-confirmed): this code previously fired *after* a structurally-valid — in practice, cryptographically *correct* — OPAQUE exchange, as a deliberate, disclosed enumeration-vs-clarity tradeoff. That tradeoff has been reversed: `docs/RATE_LIMITING_SECURITY_MODEL.md` §5/RL-003 found the same mechanism let any unauthenticated party who knew only a victim's email address impose a real, repeatable denial of service on the true account owner, using only 5 requests, well inside the per-IP rate limit's own budget. A cryptographically valid login proof — reachable only by the real password holder — now always succeeds; the automatic failed-attempt lock (`users.locked_until`) still exists and still gates further *failed* attempts, but no longer gates a request that already produced a valid proof. `docs/DESIGN_DELTA.md` has the full account of this change.
- **What may be specific:** malformed-request errors (`400 malformed_opaque_message`), rate limiting (`429`), and any error that occurs *after* authentication has already succeeded (device/credential/admin endpoints) — these don't leak anything about a still-unauthenticated identity, so there's no reason to genericize them.
