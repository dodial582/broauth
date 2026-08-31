# API Design

**Correction, 2026-09-01 — this document describes an early, pre-implementation paper design and does NOT match the shipped API.** Found during a fresh-external-developer integration exercise: a real integrator following this document's `POST /v1/token`/`POST /v1/token/refresh` section below would call endpoints that do not exist on the live server. The actual, shipped token endpoint is `POST /v1/oidc/token` (standard OAuth2/OIDC `grant_type=authorization_code`, `application/x-www-form-urlencoded` body — not a bespoke JSON `/v1/token` call), there is no refresh-token grant at all (`crates/broauth-server/src/routes/oidc/token.rs`'s own doc comment: explicitly out of scope for this phase), and DPoP is a request header, not a body field. For the real, current, authoritative API shape, use the live OIDC discovery document (`GET /.well-known/openid-configuration`) and `GET /.well-known/jwks.json` against a running deployment, plus `crates/broauth-server/src/routes/mod.rs`'s actual route table — not this file. Kept below unmodified, per this project's own documentation convention of correcting in place rather than rewriting history.

Scope note: like `DATABASE_SCHEMA.md`, this is the `broauth-server` phase's API — v0.1 itself is a library with no network endpoints. Designed on paper now per explicit request.

## Common error format (referenced by every endpoint below, not repeated per-endpoint)

```json
{
  "error_code": "machine_readable_snake_case_string",
  "message": "human-readable, generic where the specific detail would leak information"
}
```

HTTP status conveys the category (400 malformed request, 401 authentication failed, 403 authorized-but-forbidden, 404 not found, 409 conflict, 423 locked, 429 rate limited, 500 server error). `error_code` conveys the specific reason for programmatic handling. Where revealing the specific reason would itself be a vulnerability (see `PROTOCOL_SPEC.md`'s error protocol — e.g. login failure must not distinguish "no such user" from "wrong password"), the same generic `error_code` is used for both cases by design, not by omission.

## Rate limiting note (applies across all endpoints below)

Specific numeric limits below (e.g. "10/minute") are starting defaults to reason about, not independently benchmarked or research-confirmed figures — they should be treated as operator-tunable and revisited against real traffic/abuse data once the service exists, not treated as settled engineering facts.

---

## Registration flow

### `POST /v1/auth/register/start`
- **Purpose:** begin OPAQUE registration; server returns its OPRF evaluation for the client to complete registration locally.
- **Auth required:** none (this is how an account is first created).
- **Request:** `{ "opaque_message1": "<base64>" }`
- **Response (200):** `{ "opaque_message2": "<base64>", "registration_id": "<uuid>" }` — `registration_id` correlates start/finish without yet creating a `users` row (no row exists until `finish` succeeds, to avoid partial/abandoned registrations accumulating).
- **Errors:** `400 malformed_opaque_message`.
- **Rate limit:** 10/minute per source IP — this endpoint is a pre-auth surface and a natural target for account-creation abuse/enumeration.
- **Idempotent:** no — each call advances OPAQUE server-side state tied to `registration_id`.

### `POST /v1/auth/register/finish`
- **Purpose:** complete OPAQUE registration, persist the record, derive the device key, obtain the FROST-signed credential (see the registration flow in `ARCHITECTURE_DECISION.md`).
- **Auth required:** none (identity doesn't exist until this call succeeds).
- **Request:** `{ "registration_id": "<uuid>", "opaque_message3": "<base64>", "device_pk": "<base64>", "claims": {...} }`
- **Response (201):** `{ "user_id": "<uuid>", "credential": { ... } }` (credential shape per `PROTOCOL_SPEC.md`'s CDDL).
- **Errors:** `400 malformed_opaque_message`, `404 registration_id_not_found` (expired/unknown correlation), `409 registration_already_finished`.
- **Rate limit:** 10/minute per source IP, same abuse surface as `start`.
- **Idempotent:** no — a second call with the same `registration_id` after success returns `409`, it does not re-issue a credential.

## Login flow

### `POST /v1/auth/login/start`
- **Purpose:** begin OPAQUE login (AKE).
- **Auth required:** none.
- **Request:** `{ "opaque_message1": "<base64>" }` — note: no user identifier is required to be meaningfully distinguishable in the response (see error protocol below); the request itself may carry whatever identity hint OPAQUE's own message1 requires per `opaque-ke`'s API, not invented here.
- **Response (200):** `{ "opaque_message2": "<base64>", "login_id": "<uuid>" }`
- **Errors:** `400 malformed_opaque_message`. Deliberately **not** a distinct "no such user" error — see error protocol.
- **Rate limit:** 10/minute per source IP *and* a separate, stricter per-account counter once `finish` reveals which account is involved (enforces `users.failed_login_attempts`/`locked_until`, Threat Model #7).
- **Idempotent:** no.

### `POST /v1/auth/login/finish`
- **Purpose:** complete OPAQUE login, establish a `sessions` row bound to the presented DPoP key.
- **Auth required:** none (this call is what establishes auth).
- **Request:** `{ "login_id": "<uuid>", "opaque_message3": "<base64>", "dpop_proof": "<jwt>" }` — the DPoP proof here binds the session, per the "Binding" note in `PROTOCOL_SPEC.md` addendum.
- **Response (200):** `{ "session_id": "<uuid>" }` — no access token yet; that's a separate call to `/v1/token`, keeping session establishment and token issuance as distinct, individually-revocable steps.
- **Errors:** `401 authentication_failed` (covers wrong password, unknown identity, and any other OPAQUE-level failure identically — see error protocol), `403 account_disabled`. `423 account_locked` is retired (`PROTOCOL_SPEC.md`'s error protocol section) — a cryptographically correct login now always succeeds regardless of the account's automatic-lock state.
- **Rate limit:** as in `start`.
- **Idempotent:** no.

## Token operations

### `POST /v1/token`
- **Purpose:** exchange an established session for a DPoP-bound access token.
- **Auth required:** valid `session_id` + a DPoP proof matching the session's bound key.
- **Request:** `{ "session_id": "<uuid>", "dpop_proof": "<jwt>" }`
- **Response (200):** `{ "access_token": "<jwt>", "expires_in": 900 }` — 900s (15 min) as a reasoned-but-not-benchmarked default, not a researched constant.
- **Errors:** `401 session_invalid_or_dpop_mismatch`.
- **Rate limit:** 60/minute per session — this is a legitimate, frequent operation (token refresh cadence), not an abuse-prone one, so the limit is generous relative to the auth-flow endpoints.
- **Idempotent:** no — each call can mint a new token; whether repeated calls invalidate prior tokens is an implementation decision for `broauth-server`, not fixed here.

### `POST /v1/token/refresh`
- **Purpose:** obtain a new access token using DPoP proof-of-possession instead of re-running OPAQUE.
- **Auth required:** valid (possibly expired-but-within-grace) access token + fresh DPoP proof bound to the same key.
- **Request:** `{ "access_token": "<jwt>", "dpop_proof": "<jwt>" }`
- **Response (200):** `{ "access_token": "<jwt>", "expires_in": 900 }`
- **Errors:** `401 token_invalid_or_dpop_mismatch`.
- **Rate limit:** 60/minute per session, same reasoning as `/v1/token`.
- **Idempotent:** no.

### `POST /v1/token/revoke`
- **Purpose:** explicitly invalidate a token/session before natural expiry; publishes a `logout` revocation event.
- **Auth required:** valid access token + DPoP proof for the token being revoked.
- **Request:** `{ "access_token": "<jwt>" }`
- **Response (204):** empty.
- **Errors:** `401 token_invalid_or_dpop_mismatch`.
- **Rate limit:** 10/minute per session — this is a rare, deliberate user action, not a high-frequency one.
- **Idempotent:** yes — revoking an already-revoked token is a no-op success, not an error, since the end state the caller wants (token invalid) already holds.

## Credential operations

### `GET /v1/credential`
- **Purpose:** fetch the caller's current credential.
- **Auth required:** valid access token (DPoP-bound).
- **Response (200):** the credential (per `PROTOCOL_SPEC.md` CDDL).
- **Errors:** `401 token_invalid_or_dpop_mismatch`, `404 no_active_credential`.
- **Rate limit:** 60/minute — read-only, low abuse risk.
- **Idempotent:** yes (GET).

### `POST /v1/credential/present`
- **Purpose:** generate a selective-disclosure presentation for a verifier.
- **Status: not implementable, by design, until v0.2.** BBS selective disclosure is deferred (`ARCHITECTURE_DECISION.md` Problem 1) — this endpoint is specified here as an interface contract only, so the shape is settled before the underlying mechanism exists, not implemented against a mechanism that doesn't exist yet.
- **Planned request (v0.2):** `{ "access_token": "<jwt>", "reveal_claims": ["role", ...] }`
- **Planned response (v0.2):** `{ "presentation": "<bytes, BBS-proof-encoded>" }`
- **v0.1-of-the-server interim behavior, if this endpoint is exposed at all before v0.2:** it should return `501 not_implemented` rather than silently fall back to presenting the full credential under a "selective disclosure" name — a full-claims response returned from an endpoint named `present` would misrepresent what actually happened to any caller relying on the name.

## Device management

### `GET /v1/devices`
- **Purpose:** list the caller's enrolled devices.
- **Auth required:** valid access token.
- **Response (200):** `{ "devices": [ { "device_id", "enrolled_at", "last_seen_at" } ] }`
- **Rate limit:** 60/minute.
- **Idempotent:** yes (GET).

### `POST /v1/devices/register`
- **Purpose:** enroll a new device, issuing it its own credential (per the `device_keys`/`credentials` design in `DATABASE_SCHEMA.md`).
- **Auth required:** valid access token from an *already-enrolled* device (bootstrapping the very first device happens via `/v1/auth/register/finish` instead).
- **Request:** `{ "device_pk": "<base64>", "attestation_data": {...} }` (attestation optional/unshaped, per the schema's placeholder note).
- **Response (201):** `{ "device_id": "<uuid>", "credential": {...} }`
- **Errors:** `401 token_invalid_or_dpop_mismatch`, `409 device_already_registered`.
- **Rate limit:** 5/minute — device enrollment is rare; a high rate here is itself a signal worth throttling.
- **Idempotent:** no.

### `DELETE /v1/devices/{device_id}`
- **Purpose:** revoke a device and its associated credential; publishes a `device_revoked` event.
- **Auth required:** valid access token (any of the user's own devices may revoke any other, including itself — revoking one's own current device is a valid "log out this device" action).
- **Response (204):** empty.
- **Errors:** `401 token_invalid_or_dpop_mismatch`, `403 not_your_device`, `404 device_not_found`.
- **Rate limit:** 10/minute.
- **Idempotent:** yes — revoking an already-revoked device is a no-op success.

## Account

### `GET /v1/me`
- **Purpose:** fetch the caller's own account status.
- **Auth required:** valid access token.
- **Response (200):** `{ "user_id", "account_status", "created_at" }` — deliberately not the OPAQUE envelope or any other sensitive-material field.
- **Rate limit:** 60/minute.
- **Idempotent:** yes (GET).

### `DELETE /v1/me`
- **Purpose:** account deletion.
- **Auth required:** valid access token, and (recommended, not designed further here) a fresh OPAQUE re-authentication given the destructiveness of this action — flagged as an open decision, not asserted as designed.
- **Response (202):** `{ "status": "deletion_scheduled" }` — accepted-not-immediate is a reasonable default so revocation events, audit-log finalization, etc. can complete in order, but the exact deletion semantics (immediate vs. scheduled, what "deletion" means for the append-only `audit_log`/`revocation_events` tables) is a real open question, not resolved here — see Open Questions in the plan.
- **Rate limit:** 5/minute.
- **Idempotent:** yes.

## Admin (authenticated via a separate admin credential, CLI-only in v0.1-of-the-server)

### `POST /v1/admin/users/{user_id}/disable`
- **Purpose:** set `account_status = 'disabled'`; publishes an `account_disabled` event.
- **Auth required:** admin credential (mechanism not fixed — see `SYSTEM_ARCHITECTURE.md`'s Admin CLI trust-basis note).
- **Response (204):** empty.
- **Rate limit:** not rate-limited in the same sense as public endpoints — access control here is the admin-credential requirement itself, not request-rate throttling.
- **Idempotent:** yes.

### `POST /v1/admin/users/{user_id}/revoke-credentials`
- **Purpose:** revoke all of a user's active credentials; publishes `credential_revoked` events for each.
- **Auth required:** admin credential.
- **Response (204):** empty.
- **Idempotent:** yes.

### `GET /v1/admin/audit-log`
- **Purpose:** query the audit log.
- **Auth required:** admin credential.
- **Request (query params):** `subject_id`, `event_type`, `from`, `to`, `cursor` (pagination).
- **Response (200):** `{ "entries": [...], "next_cursor": "..." }`
- **Rate limit:** 30/minute — admin-tooling-scale, not public-endpoint-scale.

## OIDC Bridge (v0.2 — interface contract defined now, not implemented in v0.1-of-the-server)

Defining the contract now, before implementation, is legitimate forward design (unlike inventing BBS's wire format) because OIDC/OAuth 2.1 themselves are finished, real specs to bridge *to* — the uncertainty is in this project's own primitives (BBS, ML-DSA), not in the target protocol.

- `GET /.well-known/openid-configuration` — standard OIDC discovery document.
- `GET /v1/oidc/authorize` — standard OAuth 2.1 authorization endpoint (mandatory PKCE, per the OAuth 2.1 research in the original plan — no legacy implicit/ROPC flows ever added here).
- `POST /v1/oidc/token` — standard token endpoint; internally, this is where the bridge translates a broauth credential/session into a standard OIDC ID token — and per Threat Model #5's residual-risk note, this exact boundary is where the hardened, alg-confusion-proof token module must still be the thing minting/verifying tokens, not a more permissive standard JWT library used carelessly at the bridge seam.
- `GET /v1/oidc/userinfo` — standard OIDC userinfo endpoint, sourcing claims from the underlying credential.

## Versioning strategy

Path-prefixed (`/v1/...`), following the common REST convention: a breaking change ships as `/v2/...` alongside the still-running `/v1/...`, with `/v1/...` deprecated on a published timeline rather than removed abruptly. This is a reasonable, conventional default, not a novel design decision worth over-specifying before the API has any real consumers to break.
