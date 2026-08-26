# Design Summary: Consistency Check, Open Questions, Build Order

## Consistency check

Every component in `SYSTEM_ARCHITECTURE.md` maps to storage in `DATABASE_SCHEMA.md` and to endpoints in `API_DESIGN.md`, with one exception found while checking — a real gap, not a nitpick:

**Gap found: no mechanism exists for a third-party Credential Verifier to obtain the FROST group public key.** `SYSTEM_ARCHITECTURE.md` describes the Credential Verifier as stateless and embeddable in *any* relying party, not just this project's own server — but `DATABASE_SCHEMA.md`'s `group_public_key` column lives inside each signer's own isolated, per-signer-local `threshold_key_shards` table, with no public distribution path designed anywhere. A third-party verifier has no designed way to fetch it. **Fix, recorded here rather than silently patched:** `broauth-server` needs a public key-discovery endpoint (the same role OIDC's JWKS endpoint plays — e.g., `GET /.well-known/broauth-issuer-keys`), serving the current and recent `key_version`s' group public keys. Not added retroactively to `API_DESIGN.md` in this pass, so this document stays the record of when and how the gap was found.

Everything else checked out:
- `Auth Server` ↔ `users`/`credentials` tables ↔ `/v1/auth/*` endpoints — consistent.
- `Token Service` ↔ `sessions` table ↔ `/v1/token*` endpoints — consistent (tokens themselves are intentionally stateless/unstored, matching the "self-contained JWT" design).
- `Revocation Service` ↔ `revocation_events` table ↔ implied by `/v1/token/revoke`, `/v1/devices/{id}` DELETE, and admin endpoints — consistent.
- `KMS` ↔ per-signer-local `threshold_key_shards` — consistent (with the public-key-discovery gap above).
- `Admin CLI` ↔ `/v1/admin/*` endpoints — consistent, though the admin-credential mechanism itself is an open question (below), flagged identically in both `SYSTEM_ARCHITECTURE.md` and `API_DESIGN.md` rather than differently in each.
- `Client SDK` and `Adapter Layer` — correctly have no server-side storage of their own.

## Every open design question not resolved this session

Collected here in one place rather than scattered only in the document that happened to raise each one:

1. **`ARCHITECTURE_DECISION.md`'s protocol-flow addendum is now stale** — it specifies `device_sk = HKDF(export_key)`, a single deterministic key that breaks multi-device support. Superseded by `PROTOCOL_SPEC.md`'s corrected `HKDF(export_key ‖ device_local_seed)`, but the original document itself still needs an editing pass to match.
2. **FROST group public key discovery mechanism** — the gap found above; needs a real design pass, likely modeled on OIDC JWKS.
3. **Token Service's own signing key** — not FROST-sharded in this design; a plausible future hardening, not designed.
4. **Admin credential mechanism** — how an operator actually authenticates to the Admin CLI/API is unresolved; flagged, not designed, in both `SYSTEM_ARCHITECTURE.md` and `API_DESIGN.md`.
5. **Account deletion semantics** — `DELETE /v1/me` interacts with append-only `audit_log`/`revocation_events` tables in a way that isn't resolved (what does "delete" mean against an audit trail that may have its own retention obligations?).
6. **OPAQUE server-setup key rotation** — not designed.
7. **FROST key generation method** — distributed key generation vs. a trusted dealer for the initial `key_version`; not chosen.
8. **DPoP proof signature algorithm** — ES256/P-256 (common in existing DPoP deployments) vs. Ed25519 (consistent with the rest of this system); needs to be settled against what the hardened token module's `BoundKey` enum actually supports once that's implemented.
9. **Real-time login-phishing-relay (AiTM) resistance** — Threat Model #3 states plainly this is unsolved; no mitigation is designed anywhere in this document set.
10. **AI agent delegation** — Threat Model #11; entirely unscoped, deliberately not designed rather than papered over.
11. **Device attestation** — `device_keys.attestation_data` is a placeholder column with no attestation mechanism behind it.
12. **Revocation event delivery guarantees** — no retry/dead-letter design for SSF push delivery.
13. **Rate-limit values throughout `API_DESIGN.md`** — stated as reasoned starting points, not benchmarked figures; need revisiting against real traffic once the service exists.
14. **Audit log / revocation event retention periods** — explicitly an operator compliance decision, not fixed here.
15. **Credential wire encoding** — CBOR assumed in the CDDL, but not confirmed against `opaque-ke`/`frost-ed25519`'s actual Rust type serialization until that code is read.
16. **Exact OPAQUE ciphersuite parameters** — deferred to reading `opaque-ke`'s actual API rather than guessed.

## Recommended build order, based on actual dependencies

1. **`broauth-token`** (hardened, alg-confusion-proof verifier) — no dependency on anything else in this project; needed by both DPoP verification and any future token work. Build and prove first (attack-regression tests, fuzzing) since it's the highest-consequence-if-wrong component per the earlier core-first reasoning.
2. **`broauth-opaque`** and **`broauth-frost`** — independent of each other (one wraps `opaque-ke`, the other `frost-ed25519`); can be built in either order or in parallel.
3. **`broauth-cli`** — the integration harness; depends on all three above, exercises the full registration→login→credential-issuance→DPoP-request flow as a real, passing end-to-end test (per the v0.1 verification plan already in `ARCHITECTURE_DECISION.md`).
4. **`broauth-server`** — only after step 3's tests pass. This is where `DATABASE_SCHEMA.md` gets stood up for real and open questions #2–#8 above get resolved as actual implementation decisions, not left as paper placeholders.
5. **Adapter Layer (OIDC bridge)** — depends on `broauth-server` existing and working.
6. **BBS / ML-DSA integration** — gated on external conditions (a library confirming current-draft BBS compliance; an ML-DSA crate getting a real third-party audit), not on anything internal to this project's own build order.

This order is unchanged from the original core-first recommendation — designing the full system on paper first (this document set) was a legitimate, separate request, and produced real value (the three design flaws found and corrected above wouldn't have surfaced otherwise). But *building* still proceeds smallest-and-most-critical-first, because that ordering is about risk, not about paperwork sequencing.
