-- Fixes a real security gap: admin credentials (`bin/admin-setup.rs`,
-- docs/DESIGN_DELTA.md item 66) had no revocation mechanism before their
-- 30-day natural expiry - a leaked credential-plus-key pair stayed valid
-- for up to 30 days with no way to cut it off.
--
-- This reuses the *real* session-revocation pattern, confirmed by reading
-- `repository::sessions`'s actual code rather than assumed: the
-- authorization check itself is never a live query against
-- `revocation_events` (that table is a parallel, SSF-style audit/
-- notification trail every revocation *also* writes to per
-- docs/SYSTEM_ARCHITECTURE.md's Revocation Service design - it is not,
-- and for any existing revocable entity in this codebase never has been,
-- the actual source of truth `sessions.revoked_at`/`users.account_status`
-- already are). `admin::AdminSession` checks this table directly, the
-- same way it would check a `revoked_at` column - existence of a row for
-- a given `admin_id` means revoked; there is no "row present but not
-- revoked" state to represent, since (per admin-setup.rs's own design)
-- admin credential *issuance* is never tracked in the database at all,
-- only revocation is - the minimum new state this fix actually needs.
CREATE TABLE admin_credential_revocations (
    admin_id    UUID PRIMARY KEY,
    revoked_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
