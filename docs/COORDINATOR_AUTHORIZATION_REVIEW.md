# Coordinator Authorization Review

`docs/AUDIT_NOTES.md`'s "what an auditor should look at first" section names
one property no test or Kani proof can establish: that every caller of
`broauth_frost::aggregate` (reached via `credential::frost_sign`, in turn
reached via `credential::issue_credential`/`issue_credential_with_lifetime`
and `id_token::build_id_token`) supplies only fields that are legitimately
authorized for what they're about to sign. FROST proves the signature is
real; it proves nothing about whether the signed bytes should have existed.

**This is a real, first-pass manual code review performed by the engineer
doing this work, not an independent third-party audit.** Commissioning an
actual external auditor is outside what this session can do. What follows is
the honest substitute: every call site of the message-construction and
signing functions was located by grepping the whole workspace (not sampled),
read in full, and traced backward to where each authorization-relevant
field actually originates. Treat this document the way `docs/AUDIT_NOTES.md`
treats its own gap list - as a real, dated finding, not a substitute for the
independent review this project has always said it still needs.

## Method

```
grep -rn "issue_credential(\|issue_credential_with_lifetime(\|build_id_token(" crates/broauth-server/src/
```

found every call site in the workspace (four, all in `broauth-server`;
`broauth-cli` has its own, already-documented, separate issuer-keygen
lifecycle per `docs/AUDIT_NOTES.md`'s `broauth-cli` section and was not
re-examined here). Each was read in full, not excerpted, and every
authorization-relevant argument (`device_pk`, `claims`, `user_id`) was
traced to its actual origin.

## Call sites reviewed

### 1. `routes::oidc::token::token` -> `id_token::build_id_token` - **SAFE, confirmed**

`user_id` is `code_row.user_id`, read from `AuthorizationCodeRepository::consume(&req.code)`
- a row the server itself wrote when `GET /v1/oidc/authorize` issued the
code to a user already authenticated via the `browser_sessions` cookie
(`docs/DESIGN_DELTA.md` item 37). The client-supplied `req.client_id`/
`req.code`/`req.redirect_uri` are validated against that same stored row
(`code_row.client_id != req.client_id` is rejected) and PKCE-verified
before the code is ever consumed. No client-supplied field reaches
`user_id`. Confirmed by reading `crates/broauth-server/src/routes/oidc/token.rs`
in full.

### 2. `bin/admin-setup.rs` -> `credential::issue_credential_with_lifetime` - **SAFE, confirmed**

The only legitimate source of a `role: "admin"` credential. `claims` is
built directly in Rust via `serde_json::json!({"role": "admin", "admin_id":
..., "jkt": ...})` - a local, operator-run CLI process with no HTTP
listener and no untrusted input of any kind on this path. Confirmed by
reading `crates/broauth-server/src/bin/admin-setup.rs` in full: nothing in
this binary parses network input before constructing `claims`.

### 3. `routes::register::register_finish` -> `credential::issue_credential` - **VULNERABLE, confirmed and fixed**

`claims` was `req.claims: Value`, taken **verbatim from the unauthenticated
registration request body** and passed through `claims_as_map` with no
filtering. `register_finish` requires only a completed OPAQUE registration
- proof that the caller knows a password they just chose, nothing about
privilege level. **Concrete, verified exploit**: an anonymous caller could
`POST /v1/auth/register/finish` with `claims: {"role": "admin", "admin_id":
"<attacker-chosen-uuid>"}` for a `device_pk` they generated and hold
themselves, and the server would run the real, honest, 3-signer FROST
ceremony and return a genuinely, correctly signed admin credential -
verified live end-to-end (see "Verification" below), not inferred from
reading the code alone. Presenting that credential plus a matching DPoP
proof to `admin::AdminSession` passes every check it performs (`role ==
"admin"` - attacker-supplied; `jkt` matches - attacker's own key;
not expired - a full hour; not revoked - `admin_credential_revocations`
was never populated for this never-legitimately-issued `admin_id`),
granting full, unrestricted access to every `/v1/admin/*` endpoint:
listing all users, disabling any account, reading the full audit log.

### 4. `routes::recovery::redeem` -> `credential::issue_credential` - **VULNERABLE, confirmed and fixed**

Identical root cause to (3): `req.claims: Value` from the unauthenticated
`recovery/redeem` request body, through the same `claims_as_map` (imported
directly: `use crate::routes::register::claims_as_map;`). Reaching this
endpoint requires a real account and its correct recovery secret - not
zero authentication like (3), but still no legitimate path to admin
authority, so the same escalation applies to anyone who knows (or
successfully recovers) any account's recovery secret, including a
legitimate account holder recovering their own, non-admin account.

## Fix applied

Both vulnerable call sites share exactly one function, `routes::register::claims_as_map`
(`recovery.rs` imports it rather than duplicating it) - fixing it once
closes both. `RESERVED_CLAIM_KEYS = ["role", "admin_id", "jkt"]` (the exact
three keys `admin::AdminSession` reads) are now rejected outright, by key
presence regardless of value, with a new, distinguishable
`ServerError::ReservedClaimKey` (400, `reserved_claim_key`) - not silently
stripped, so a caller attempting to set one gets an honest error rather
than a credential quietly missing what it asked for. `bin/admin-setup.rs`
never calls `claims_as_map` (it builds its `claims` map directly in Rust,
per call site 2 above), so the legitimate admin-issuance path is
unaffected.

## Verification

`crates/broauth-server/tests/claims_authorization_tests.rs`, five tests,
against the real HTTP `Router` (no shortcut through `issue_credential`
directly - the bug lived in what the unauthenticated JSON boundary let
through, so the fix had to be proved at that boundary):

- `register_finish_rejects_self_issued_admin_role` - the exact exploit
  above; run **before** the fix, this test failed with the server
  returning `201 Created` and a genuinely FROST-signed admin credential
  (real 64-byte signature, real 3-round ceremony against the test's real
  separate signer processes) - captured in this file's own commit history
  as the RED step, not asserted after the fact.
- `register_finish_rejects_self_issued_admin_id` / `..._jkt` - each of the
  other two reserved keys independently.
- `register_finish_still_succeeds_with_ordinary_claims` - regression
  guard: non-reserved claims (`{"display_name": "..."}`) still issue a
  credential normally; this fix rejects three specific keys, not `claims`
  generally.
- `recovery_redeem_rejects_self_issued_admin_role` - the same exploit
  through call site 4, via a real register -> login -> recovery/register ->
  recovery/redeem flow, not a shortcut.

All five pass after the fix (`cargo test --package broauth-server --test
claims_authorization_tests`).

## What this review does and does not close

**Closes**: the two concrete, exploitable instances found in the current
codebase. Both are now structurally rejected at the one choke point they
shared, with tests proving the rejection happens at the real HTTP boundary.

**Does not close**: the general caller-discipline burden `docs/AUDIT_NOTES.md`
already names. `credential_signing_bytes`/`id_token_signing_input` still
perform no authorization check of any kind by design (see their doc
comments, updated as part of this review) - a *future* call site that
repeats this exact mistake (piping unauthenticated request fields into
`claims` or `user_id` without going through `claims_as_map` or an
equivalent, already-authenticated source) would reintroduce the same class
of bug, and nothing in the type system prevents that. This review covered
every call site that exists today, not every call site that could ever be
added. An independent, external audit remains the real, still-open
recommendation `docs/AUDIT_NOTES.md` has always made for this property.
