# Database Schema (PostgreSQL)

**Status, 2026-10-09: this is the pre-implementation paper design. The authoritative schema is the migrations in `crates/broauth-server/migrations/` (0001-0029)**, which differ from what is written below. Two examples:
- `users` has an `email TEXT NOT NULL` column with a unique index (`0001_users.sql`), and an `auth_epoch` column (`0029_revocation_closure.sql`).
- OAuth clients, refresh tokens, revocation events, rate-limit counters and the other later tables are not described here at all.

Corrections to individual claims below are marked inline. Anything not marked has not been re-checked; use the migrations.

Scope note: this is the schema for `broauth-server` (the later, networked phase), not the v0.1 core library, which has no persistent storage at all. Designed on paper now per explicit request, so it exists once that phase actually starts.

**A design flaw found and corrected while writing this document:** the originally-requested `threshold_key_shards` table, if implemented as one shared table holding every signer's shard, recreates exactly the single point of compromise FROST exists to eliminate — an attacker who breaches that one database gets every shard and can reconstruct the full issuer key. The corrected design: there is no central shard table. Each FROST signer process holds its own single shard in its own isolated store (ideally a separate database instance, separate operator, or HSM-backed secret per signer — not co-located with the others). The schema below reflects the *per-signer-local* table, documented once, understood to be replicated in isolation across each signer's own infrastructure.

## `users`

Identified by a server-generated UUID, not email — email is mutable, not guaranteed present or unique across the lifetime of an OPAQUE identity, and using it as a primary key would leak it into every foreign-key reference throughout the schema.

```sql
CREATE TABLE users (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    opaque_envelope        BYTEA NOT NULL,          -- the OPAQUE registration record, as serialized
                                                     -- by opaque-ke's own wire format. Not password-
                                                     -- equivalent (see THREAT_MODEL.md #1) but still
                                                     -- the single most sensitive column in this table.
    account_status         TEXT NOT NULL DEFAULT 'active'
                             CHECK (account_status IN ('active','locked','disabled')),
    failed_login_attempts  INTEGER NOT NULL DEFAULT 0,
    locked_until           TIMESTAMPTZ,             -- NULL when not locked. [Corrected 2026-10-09:
                                                     -- enforces nothing. Login writes and clears it
                                                     -- but never reads it (RL-003 Policy A,
                                                     -- RATE_LIMITING_DECISIONS.md §4); the rate
                                                     -- limiter is what bounds guessing.]
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);
```
*[Corrected 2026-10-09: the shipped table does have `email TEXT NOT NULL` and `CREATE UNIQUE INDEX idx_users_email` (`0001_users.sql`). Login looks users up by email. The paragraph below is the original design rationale.]* No index beyond the primary key: there is no query pattern that looks up a user by anything other than `id` (which is how a session/credential would reference them) — an email/username column, if one is ever added as a *login hint* rather than an identifier, would need its own index at that time, not speculatively now.

## `device_keys`

**Design correction made here, not in the original ask:** deriving a single device key as `HKDF(export_key)` (as originally written in `ARCHITECTURE_DECISION.md`'s protocol-spec addendum) is deterministic in the password alone — two different physical devices logging in with the same password would derive the *identical* key, which breaks the entire premise of a per-device table. The corrected derivation is `device_sk = HKDF(export_key || device_local_seed)`, where `device_local_seed` is generated once, locally, by each device at first enrollment, and never leaves it. `ARCHITECTURE_DECISION.md` should be updated to reflect this before implementation — flagged here as an open item.

```sql
CREATE TABLE device_keys (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_pk         BYTEA NOT NULL UNIQUE,        -- Ed25519 public key, 32 bytes
    attestation_data  JSONB,                        -- placeholder: no attestation mechanism is
                                                     -- designed yet; nullable, not fabricated.
    enrolled_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at      TIMESTAMPTZ,
    revoked_at        TIMESTAMPTZ                   -- NULL while active
);

CREATE INDEX idx_device_keys_user_id ON device_keys(user_id);
-- Justification: every "list my devices" / revoke-on-behalf-of-user operation
-- filters by user_id; without this index that's a full table scan.
```

## `credentials`

One row per (user, device) pairing — a device is enrolled by having a credential issued that binds its `device_pk`.

```sql
CREATE TABLE credentials (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_key_id      UUID NOT NULL REFERENCES device_keys(id) ON DELETE CASCADE,
    suite_id           TEXT NOT NULL DEFAULT 'ed25519-frost-v1',
                                                     -- identifies the crypto suite so a future
                                                     -- BBS-based suite (v0.2+) can coexist with
                                                     -- this one rather than requiring a migration.
    claims             JSONB NOT NULL,
    issuer_key_version INTEGER NOT NULL,             -- which FROST group-key generation signed this;
                                                      -- supports key rotation without invalidating
                                                      -- every previously-issued credential at once.
    issuer_signature   BYTEA NOT NULL,                -- 64 bytes, Ed25519/FROST-Ed25519 signature
                                                       -- over the rest of this row's canonical form.
    issued_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at         TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ
);

CREATE INDEX idx_credentials_user_id ON credentials(user_id);
-- Justification: "list my credentials" / revoke-all-for-user.
CREATE INDEX idx_credentials_device_key_id ON credentials(device_key_id);
-- Justification: revoking a device must find and revoke its associated credential.
CREATE INDEX idx_credentials_expires_at ON credentials(expires_at) WHERE revoked_at IS NULL;
-- Justification: a background job needs to find soon-to-expire, not-yet-revoked credentials
-- efficiently; partial index avoids indexing already-revoked rows that will never match.
```

No `claims` schema is fixed at the SQL level (JSONB, not separate typed columns) because claim sets are inherently extensible and application-defined — adding a typed column per possible claim would be exactly the kind of speculative design this document is trying to avoid.

## `sessions`

**Justification for existing at all:** access tokens are designed to be self-contained and DPoP-verified without a server-side lookup on every request (see `SYSTEM_ARCHITECTURE.md`'s Token Service). A `sessions` row exists only for the short window between a completed OPAQUE login and the first token issuance, and to support real, expected UX (list active sessions, revoke one specific session) that pure stateless tokens can't provide on their own.

```sql
CREATE TABLE sessions (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    dpop_jkt       TEXT NOT NULL,                    -- JWK thumbprint of the DPoP key bound at login,
                                                      -- per RFC 9449 - identifies the session without
                                                      -- storing the public key redundantly in full.
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ
);

CREATE INDEX idx_sessions_user_id ON sessions(user_id);
-- Justification: "list my active sessions."
CREATE UNIQUE INDEX idx_sessions_dpop_jkt ON sessions(dpop_jkt) WHERE revoked_at IS NULL;
-- Justification: a given DPoP key should map to at most one active session at a time;
-- also the natural lookup path when a request's DPoP proof arrives.
```

## `revocation_events`

Append-only log; this is what the Revocation Service turns into CAEP-profile SETs (see `SYSTEM_ARCHITECTURE.md`).

```sql
CREATE TABLE revocation_events (
    sequence_number  BIGSERIAL PRIMARY KEY,          -- monotonically increasing - CAEP/SSF delivery
                                                      -- and dedup both need a strict, gap-tolerant order,
                                                      -- which a plain UUID doesn't provide.
    event_type       TEXT NOT NULL
                       CHECK (event_type IN ('logout','device_revoked','credential_revoked','account_disabled')),
    subject_id       UUID NOT NULL,                  -- user_id, device_key_id, or credential_id
                                                      -- depending on event_type; not a strict FK because
                                                      -- it can reference any of three different tables.
    occurred_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    set_payload      JSONB NOT NULL                  -- the actual CAEP SET claims, retained for audit/
                                                      -- replay/debugging, not just derived on the fly.
);

CREATE INDEX idx_revocation_events_subject_id ON revocation_events(subject_id);
-- Justification: a relying party or admin action needs "all revocation events for this subject."
```

Delivery-retry/dead-lettering to SSF subscribers is a real operational concern for `broauth-server` but is not designed here as a separate table — it's a reasonable v0.1-of-the-server simplification, not something to speculatively schema now without a concrete delivery-guarantee requirement to design against.

## `threshold_key_shards` (per-signer-local — see the correction above; not a shared table)

```sql
-- This table exists once per FROST signer process, in that signer's own isolated store.
-- It is never replicated into or queried from a shared central database.
CREATE TABLE threshold_key_shards (
    key_version      INTEGER PRIMARY KEY,            -- which issuer-key generation this shard belongs to
    signer_index     INTEGER NOT NULL,                -- this signer's index within the t-of-n group
    group_public_key BYTEA NOT NULL,                  -- public - safe to also hold here for convenience
    shard_ciphertext BYTEA NOT NULL,                   -- this signer's FROST key shard, encrypted at
                                                        -- rest (KMS/HSM-wrapped) - never stored plaintext
                                                        -- even within this single-signer-local table.
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at        TIMESTAMPTZ                       -- NULL while this key_version is active
);
```
No indexes beyond the primary key: this table holds, at most, a handful of rows per signer (current + a few historical key versions) — indexing anything here would be speculative for a table this small.

## `audit_log`

```sql
CREATE TABLE audit_log (
    id           BIGSERIAL PRIMARY KEY,
    event_type   TEXT NOT NULL,                       -- 'login_success','login_failure','registration',
                                                        -- 'credential_issued','credential_revoked',
                                                        -- 'admin_action', etc. - open list, not an enum,
                                                        -- because new event types will be added over
                                                        -- time and an enum migration for each is friction
                                                        -- without a matching benefit at this stage.
    subject_id   UUID,                                  -- nullable: pre-authentication events
                                                         -- (e.g. login_failure before identity is known)
                                                         -- may have no subject yet.
    actor_id     UUID,                                  -- who performed the action - the subject
                                                         -- themselves, or an admin (nullable for
                                                         -- system-initiated events).
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    details      JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX idx_audit_log_subject_id ON audit_log(subject_id);
-- Justification: "show me this user's history" is the primary read pattern for this table.
CREATE INDEX idx_audit_log_occurred_at ON audit_log(occurred_at);
-- Justification: retention-policy deletion jobs and time-range compliance queries both filter on this.
```

**Retention policy: explicitly not fixed here.** A specific number of days/years is a compliance decision that depends on the operator's actual jurisdiction and regulatory obligations (which vary and were not specified) — asserting a number like "90 days" or "7 years" without a real compliance target to design against would be exactly the kind of unsupported claim this project is avoiding. The operator must set this deliberately; the schema only needs `occurred_at` indexed to make whatever policy is chosen enforceable.

## Consistency notes carried forward

- `credentials.device_key_id` and `device_keys` together mean the "one deterministic device key" flaw is fixed at the schema level, but `ARCHITECTURE_DECISION.md`'s protocol-spec addendum still describes the old, single-key derivation — that document needs a follow-up correction to `device_sk = HKDF(export_key || device_local_seed)` before implementation, so the two documents don't disagree.
