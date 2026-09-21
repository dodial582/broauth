# Audit Brief

The one document written specifically for an incoming external auditor's
first hour, not for this project's own contributors (that's
`docs/AUDIT_NOTES.md`) or an operator (`docs/DEPLOYMENT.md`/`docs/OPERATIONS.md`).
It answers one question: **where exactly do you look, and what exactly are
you checking, to evaluate the one property in this codebase a passing test
suite gives the least assurance about.**

Every file:line below was found by grep against the real, current tree
(`grep -rn "issue_credential\|frost_sign\|claims_as_map" crates/ --include="*.rs"`,
plus a second pass for `build_id_token`, its one indirect path into
`frost_sign` the first grep can't see by name) and confirmed by reading
the surrounding function - not recalled from memory, and not copied from
an earlier draft of this document without re-checking.

> **Staleness note (2026-09-22).** This brief was written at `f2f2dde`
> (2026-08-27) and not revised until now. Re-running its own grep against the
> current tree: 9 of its 13 file:line references had drifted (corrected below,
> old value struck through), and one call site was missing entirely - the
> `refresh_token` grant's `build_id_token` call (DESIGN_DELTA #134). The
> invariant itself and its status are unchanged: still open, still pending
> external audit. As the brief itself says, re-run the grep rather than trust
> these references.

## The coordinator invariant, stated precisely

`broauth_frost::aggregate` (via `credential::frost_sign`) proves that at
least `min_signers` genuine signers, each holding a genuine FROST key
share, produced a valid threshold signature over one exact byte string.
**It proves nothing about whether those bytes should have been signed.**
Every signed payload - a user credential, an admin credential, an OIDC
ID token - is constructed by `broauth-server` from caller-supplied
`device_pk`, `claims`, and `user_id` (or, for ID tokens, `user_id` and
`client_id`) *before* any FROST call happens. A coordinator that is
compromised, or simply buggy, in *how it builds that message* - never in
how it talks to signers - still produces a perfectly valid, perfectly
verifiable signature over whatever it constructed. No property of a valid
signature distinguishes "the right message was signed" from "a message
was signed correctly." This cannot be checked by inspecting a signature at
all - only by tracing every real call site below and confirming each
one's inputs are legitimately authorized, not merely well-typed.

## Every real call site

*(Section as of DESIGN_DELTA #154 — call sites re-derived from the current tree; #134 added one; re-checked 2026-09-22 against the tree and the ledger through #172.)*

**`claims_as_map` (`crates/broauth-server/src/routes/register.rs:~~111~~ 155`,
the single enforcement point both authenticated-input paths funnel
through):**

- `crates/broauth-server/src/routes/register.rs:~~143~~ 204` - `register_finish`,
  called with `req.claims`, the unauthenticated caller's own JSON request
  body. This is the exact call site the admin-bypass vulnerability lived
  in (see below).
- `crates/broauth-server/src/routes/recovery.rs:~~141~~ 176` - `redeem`, called
  with `req.claims`, again the unauthenticated caller's own JSON request
  body (recovery-secret possession-gated, but the request body itself is
  not otherwise authenticated). The second, independently-discovered
  instance of the same vulnerability.

**`issue_credential`/`issue_credential_with_lifetime`
(`crates/broauth-server/src/credential.rs:52`, `:81`):**

- `crates/broauth-server/src/routes/register.rs:~~151~~ 206` - `register_finish`,
  called with `claims` from `claims_as_map` immediately above (line ~~143~~ 204)
  and `device_pk` decoded directly from the same unauthenticated request
  body. **Unauthenticated caller input reaches a real FROST signing
  ceremony on this path.**
- `crates/broauth-server/src/routes/recovery.rs:~~148~~ 183` - `redeem`, same
  shape: `claims` from `claims_as_map` (line ~~141~~ 176), `device_pk` decoded
  from the unauthenticated request body. **Unauthenticated caller input
  reaches a real FROST signing ceremony on this path.**
- `crates/broauth-server/src/bin/admin-setup.rs:~~76~~ 77` - `main`, called with
  `claims` built directly in Rust from local values only (`admin_id:
  Uuid::new_v4()`, a `jkt` computed locally via `broauth_token::create_dpop_proof`/`verify_dpop_proof`,
  `role: "admin"` as a literal) - confirmed by reading this file in full:
  it never calls `claims_as_map`, never parses JSON from a network
  request, and requires local `SECRETS_DIR`/age-identity/`signers.json`
  access to run at all. **This is the one legitimate source of a
  `role: "admin"` claim in the entire codebase.** Any call site that
  constructs `claims` its own way, bypassing `claims_as_map`, reopens
  exactly the class of bug below - this file is the pattern a future
  addition must not imitate for *unauthenticated* input.
- `crates/broauth-server/src/credential.rs:58` - `issue_credential`'s own
  body, delegating to `issue_credential_with_lifetime` with a fixed
  1-hour lifetime. Not an independent caller; listed for completeness
  since it's a real call site of the `_with_lifetime` function.

**`frost_sign` (`crates/broauth-server/src/credential.rs:~~174~~ 200`, called by
name at two points, plus one indirect path):**

- `crates/broauth-server/src/credential.rs:99` -
  `issue_credential_with_lifetime`'s own body. Every credential-issuance
  call site above reaches `frost_sign` through here.
- `crates/broauth-server/src/id_token.rs:82` - `build_id_token`'s EdDSA
  path (the RS256 path, `BROAUTH_SIGNING_ALG=RS256`, bypasses this
  function entirely - see `rsa_signing`'s own module doc comment;
  `docs/DESIGN_DELTA.md` item 109). `build_id_token` itself is called
  from ~~exactly one place~~ **two places** (see the refresh-grant bullet below): `crates/broauth-server/src/routes/oidc/token.rs:~~121~~ 227`,
  with `user_id: code_row.user_id` (a value this server itself wrote into
  `authorization_codes` when `/authorize` issued the code to an
  already-cookie-authenticated user - never taken from this request's own
  fields) and `nonce: code_row.nonce.as_deref()` (copied verbatim from the
  original `/authorize` request, also server-recorded). **No `claims` map
  is involved in the ID-token path at all** - its claim set is fixed
  (`iss`/`sub`/`aud`/`exp`/`iat`/`nonce`), not attacker-extensible the way
  a credential's `claims: BTreeMap<String, Value>` is. This is a real,
  structural difference from the credential-issuance paths above, worth
  an auditor's explicit note: the ID-token path's exposure is entirely
  about `user_id`/`nonce` provenance, not about a claims-filtering check.
- **Added 2026-09-22 — missing from this brief since the refresh grant landed
  (DESIGN_DELTA #134, hardened in #135):**
  `crates/broauth-server/src/routes/oidc/token.rs:362`, the `refresh_token`
  grant, is a second caller of `build_id_token`. Its inputs: `user_id:
  refresh_row.user_id` (a row this server wrote when it issued the refresh
  token), `client_id: req.client_id` - taken from the request, but rejected
  unless it equals `refresh_row.client_id` (`token.rs:296`), so `aud` is still
  server-bound - and `nonce: None` (OIDC Core §12.2). The same provenance
  question applies: trace `refresh_row` back to the code exchange that created
  it.

## Concrete risk example: the admin-bypass vulnerability

*(Section as of DESIGN_DELTA #98 — the `ReservedClaimKey` rejection is still at `register.rs:159`; re-checked 2026-09-22 against the tree and the ledger through #172.)*

A real, confirmed, now-fixed instance of exactly the class of bug this
invariant names as hardest to catch by code review. Before
`docs/DESIGN_DELTA.md` items 96-98, an unauthenticated caller of either
`register_finish` or `recovery::redeem` could submit
`claims: {"role": "admin", "admin_id": "...", "jkt": "..."}` in their own
request body and receive a genuinely, correctly FROST-signed admin
credential in return - a complete bypass of the entire admin surface,
verified live against the real HTTP router before it was fixed, not
inferred from reading the code. Fixed by making `routes::register::claims_as_map`
(the enforcement point named above) reject `role`/`admin_id`/`jkt` outright
with a new `ServerError::ReservedClaimKey` (400), rather than silently
stripping them. Six regression tests,
`crates/broauth-server/tests/claims_authorization_tests.rs`, written and
run RED before the fix, per this project's own TDD convention. Full
account, including every other call site reviewed and confirmed safe at
the time: `docs/COORDINATOR_AUTHORIZATION_REVIEW.md`.

**What this fix does not close, and an auditor should treat as still
open**: `claims_as_map` is a discipline every *current* call site happens
to follow correctly. Nothing in the type system stops a future call site
from constructing signed `claims` its own way, bypassing this function
entirely, the same way the original bug did before it was caught. This
review covered every call site that exists today, not every one that
could ever be added - re-running the grep at the top of this document
against the tree an auditor is actually reviewing, not trusting this
document's file:line references to still be current, is the correct first
step.

## The Kani attempt: what it did and did not close

*(Section as of DESIGN_DELTA #59 — no later Kani work; re-checked 2026-09-22 against the tree and the ledger through #172.)*

`docs/DESIGN_DELTA.md` items 55-59 have the full, honest account; summarized
precisely here because an auditor's time budget depends on knowing exactly
what remains unverified. The message-construction step
(`broauth-signing-input::credential_signing_bytes`/`id_token_signing_input`)
was extracted into its own dependency-free crate specifically so it could
be checked in isolation from async/network/DB orchestration. Three
independent Kani harnesses were written and actually run - not just
written - targeting the narrower, mechanically-provable property a pure
function *can* establish (that the encoding itself never collapses two
different authorized identities into byte-identical signed output), as
opposed to whether a given caller's inputs were legitimately authorized in
the first place, which no pure-function proof can establish at all. All
three runs hit genuine CBMC resource exhaustion - `out of memory` after
~10 minutes (fully-symbolic `device_pk`), ~31 minutes (a single symbolic
byte within `device_pk`, every other field concrete), and under 2.5
minutes (a single symbolic `i32` scalar, `issuer_key_version`) of real
compute respectively - rather than converging to a proof or a
counterexample. This is a real, measured finding confirming CBMC cannot
practically verify code that calls `serde_json`'s real serializer for
this struct shape on available hardware, not a limitation this project
gave up on trying to overcome.

**The upshot for this audit**: the coordinator-authorization invariant
above is exactly as open today as it would be with no Kani attempt at
all. "An auditor has to trace every caller of `frost_sign` by hand" - the
list above - is the accurate, current description of how this property is
actually checked. Kani closed nothing about caller discipline; it was
never the tool that could have.

## Recommended audit scope and entry point

*(Section as of DESIGN_DELTA #154; B5 still pending — no external audit has happened (#152, #170); re-checked 2026-09-22 against the tree and the ledger through #172.)*

**Start here**: the ~~five~~ six real call sites listed under "Every real call
site" above, in this order - `routes::register::register_finish`,
`routes::recovery::redeem`, `bin/admin-setup.rs`, `routes::oidc::token::token`
(both `build_id_token` paths: the code exchange and the refresh grant), then `credential::frost_sign_ceremony` itself
(release blocker B3's failover logic, `docs/DESIGN_DELTA.md` item 107, extended
to round-2 failover in item 154 (`frost_sign_attempt`, `credential.rs:279`) -
new since the last audit-facing review, changes *which* signers are
contacted but not the authorization question above). For each, confirm:
does every value fed into `claims`/`device_pk`/`user_id`/`nonce` trace
back to either (a) a value this server itself wrote earlier in the same
flow, or (b) a value that is safe for an unauthenticated caller to choose
freely (a fresh device public key is meant to be caller-chosen; a `role`
claim is not).

**Explicitly out of scope for this brief** (covered elsewhere, not because
they're less important): the cryptographic primitives themselves
(`docs/AUDIT_NOTES.md`'s per-crate tables - OPAQUE/FROST/DPoP/Ed25519
contracts and what each caller must guarantee); the Byzantine-signer and
signer-failover test coverage (`docs/AUDIT_NOTES.md` items 7, `docs/DESIGN_DELTA.md`
107); the RS256 signing mode's own dependency choice
(`docs/DESIGN_DELTA.md` item 109 - a real `RUSTSEC` advisory was found
and the dependency replaced before shipping, not suppressed); operational
concerns (`docs/DEPLOYMENT.md`, `docs/OPERATIONS.md`).

**What would close B5**: nothing in this codebase can close it - by
design, this item is marked `PENDING EXTERNAL AUDIT` in
`docs/AUDIT_SUMMARY.md`, not `CLOSED`, and stays that way until an actual
external audit of the call sites above has happened. This document exists
to make that audit's first hour productive, not to substitute for it.
