# Final Adversarial Review — Phase 10

Produced by `/engineering:deploy-checklist` Phase 10, reading `docs/CURRENT_STATUS.md`
and every prior phase artifact as baseline. Per this phase's own instruction:
every claim below was actually re-attacked this session — not re-asserted,
not defended by default. Two attacks found nothing (the claims survived,
reported as such, not silently omitted). One attack found a real,
previously-undiscovered bug. Evidence tags: **FACT** / **EXTERNAL** /
**INFERENCE** / **UNKNOWN**.

## Attack 1 — is `claims_as_map` really the exhaustive choke point? (Phase 2's core security claim)

**Attempted falsification**: re-grepped every call site of
`issue_credential`/`issue_credential_with_lifetime`/`build_id_token`/
`frost_sign` across the entire workspace, fresh, not trusting the Phase 2
citation. Also noticed `RESERVED_CLAIM_KEYS` is now `["admin_id", "jkt"]`
— only 2 entries, not 3 as every prior document (including this program's
own Phase 2 output) described — and investigated whether `role` protection
had silently regressed.

**Result: survived.** Same 4 call sites found, no new one. `role` is
checked separately, by value (`map.get("role")...== Some("admin")`), not
by key presence in the array — exactly matching `docs/DESIGN_DELTA.md`
item 98's already-documented correction, which this program's own Phase 2
had already cited correctly. The claim holds; this was a real attempt to
find a regression, not a formality.

## Attack 2 — authorization-code atomicity under a genuine concurrent race (closes a named Phase 2 UNKNOWN)

**Attempted falsification**: `docs/SECURITY_REVIEW.md` (Phase 2) explicitly
flagged this as UNKNOWN — the atomic `UPDATE...WHERE consumed_at IS
NULL...RETURNING` pattern was verified by reading source, never by an
actual concurrent attack. Fired **5 truly simultaneous** (`Promise.all`)
token-exchange requests for the identical, real, live authorization code.

**Result: survived, decisively.** `statuses: [400, 400, 400, 400, 200]` —
exactly one request succeeded, the other four correctly got `400
invalid_grant`. Real, live proof, not source-reading. This UNKNOWN is now
closed.

## Attack 3 — DPoP `jti` replay atomicity under a genuine concurrent race (closes the sibling Phase 2 UNKNOWN)

**Attempted falsification**: same method, same rationale — fired 5
simultaneous requests to `GET /v1/me`, all bearing the **identical** DPoP
proof (same `jti`, same signature).

**Result: survived, decisively.** `statuses: [401, 401, 401, 401, 200]` —
exactly one succeeded. The `INSERT ... ON CONFLICT (jti) DO NOTHING`
pattern holds under real concurrency, not just sequential testing. This
UNKNOWN is now closed too.

## Attack 4 — is "no graceful shutdown" really true everywhere, or did Phase 5 just not look hard enough?

**Attempted falsification**: Phase 5's finding was based on grepping two
specific files (`broauth-server`/`broauth-signer` `main.rs`). Re-ran the
search across the **entire workspace** (`grep -rn "graceful_shutdown\|
signal::ctrl_c\|SIGTERM" crates/`) in case a shared library crate or a
middleware layer registered a handler Phase 5 missed.

**Result: survived, strengthened.** Zero matches anywhere in the
workspace, not just the two files originally checked. The finding is
real and now known to be complete, not merely "the two obvious places
were empty."

## Attack 5 — does the CORS gap actually matter, or is it just discovery/JWKS (arguably lower-stakes)?

**Attempted falsification**: Phase 4 tested CORS on unauthenticated
endpoints only (discovery, JWKS, token). Fired a real preflight
(`OPTIONS`, `Origin`, `Access-Control-Request-Method`) at `GET /v1/me` —
a DPoP-protected, authenticated endpoint, the kind of call a browser-only
SPA would actually need to make after login.

**Result: extended, not survived as originally scoped.** `405 Method Not
Allowed`, zero CORS headers — identical to the unauthenticated endpoints.
The BFF-is-currently-mandatory-for-cross-origin-SPAs finding from Phase 4
is confirmed to apply to the actual authenticated API surface, not just
the discovery metadata a reader might dismiss as lower-stakes.

## Attack 6 — the real find: does quorum loss actually fail *cleanly*, or does it leave damage behind?

**This is where adversarial review earned its purpose.** Phase 6 verified
quorum loss produces a clean HTTP-level rejection ("Registration failed")
and concluded the system "fails closed." This phase asked the harder
question Phase 6 didn't: **fails closed for the credential — but what
about everything written to the database *before* the FROST ceremony ran
and failed?**

**FACT, checked directly against the database, not the UI's error
message**: `SELECT email FROM users WHERE email =
'quorum-loss-test@broauth.local'` — **a real row exists.** `SELECT
count(*) FROM credentials c JOIN users u ON c.user_id = u.id WHERE
u.email = '...'` — **zero.** A real, permanent user account was created;
no credential was ever issued for it.

**FACT, source (`crates/broauth-server/src/routes/register.rs::register_finish`)**:
`users.create()` and `device_keys.create()` are independent, separately
committed writes that happen **before** `issue_credential()` (the real
network round-trip to signer processes) — there is no transaction
wrapping user creation, device-key creation, and credential issuance as
one atomic unit. Any failure in `issue_credential` — quorum loss, a
transient network blip, a slow signer exhausting a client timeout — commits
the user and device-key rows regardless, then fails only the credential
step.

**FACT, migration schema**: `CREATE UNIQUE INDEX idx_users_email ON users
(email)` — email is globally unique. **This means the affected email is
now permanently unable to complete a clean registration ever again** — a
second `register_start`/`register_finish` attempt with the same email
will fail the unique constraint, not create a fresh row.

**FACT, live-tested this phase**: logged in with the orphaned account's
real credentials (the password it registered with) — **login succeeded**,
reaching `/v1/oidc/authorize` normally. Investigated further: grepped
every use of `CredentialRepository` in the codebase — it is written to in
exactly one place (`register_finish`) and **read back nowhere** — no
route ever queries the `credentials` table again. This meaningfully
narrows the real-world impact: the orphaned account is not "bricked" for
authentication purposes — OPAQUE login and OIDC sessions work normally
against it. What's actually lost is the `credentials` table row itself
(a write-once artifact, per its own design, not consulted by any
authorization decision this session found) — plus the client-facing
confusion of being told registration failed when a real, permanent
account with that email now silently exists.

**Severity, stated precisely, not inflated or minimized**: not an
authentication bypass, not a privilege escalation, and not (as first
suspected) full account bricking. It is a real **data-integrity /
reliability bug with a genuine availability edge**: any transient failure
between user-row creation and credential issuance completing —
quorum loss, but also a lone slow/unreachable signer during failover, or
a network blip — permanently and silently squats that email address,
with the client told the operation failed. The user's actual recovery
path (log in with the password they used, even though told registration
failed) is real but neither obvious nor documented anywhere. **Not
specific to quorum loss** — quorum loss was simply the reproduction
vector Phase 6 happened to use; the root cause is the missing transaction
boundary, and it is reachable by any `issue_credential` failure.

## Attacks that were not attempted, and why (honest scoping, not an oversight)

- **Re-attacking the backup/restore drill** (Phase 6) — not repeated; it
  was already the most exhaustively evidenced claim in the program (three
  independent proofs: session survival, `id_token` verification, and a
  brand-new post-restore registration). Diminishing returns relative to
  this phase's time budget.
- **Re-attacking the DPoP algorithm-identifier finding** (Phase 3) — not
  repeated; it is a primary-source-cited, mechanically reproduced finding
  (RFC 9864's own IANA registry export), not a probabilistic or
  timing-sensitive claim a second attempt could plausibly overturn.
- **A second full concurrent-load run** (Phase 7) — not repeated; the
  original already tested up to 600 requests across two separate
  endpoints with consistent results.

## Summary

| Claim attacked | Outcome |
|---|---|
| `claims_as_map` exhaustiveness | Survived |
| Authorization-code atomicity under real concurrency | Survived — closes a named Phase 2 UNKNOWN with direct proof |
| DPoP `jti` replay atomicity under real concurrency | Survived — closes the sibling Phase 2 UNKNOWN |
| No graceful shutdown anywhere in the workspace | Survived, strengthened (workspace-wide, not two files) |
| CORS gap applies to protected endpoints too | Extended — confirmed on `/v1/me`, not just public metadata |
| Quorum loss "fails cleanly" | **Falsified as originally stated** — fails closed on the credential, but leaves a real, permanent orphaned account behind; new root cause identified (missing transaction boundary around `register_finish`), broader than the quorum-loss scenario that revealed it |

**One new real defect found and documented this phase, not silently
folded into an existing finding**: the non-atomic registration writes
in `register_finish`. This belongs in Phase 11's fix queue and Phase 12's
gate table as its own line item.
