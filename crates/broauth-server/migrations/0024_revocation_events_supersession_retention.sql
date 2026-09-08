-- Supports pruning `session_superseded` rows without a sequential scan.
--
-- WHY ONLY THAT EVENT TYPE. `revocation_events` is documented as an
-- append-only, SSF-style publication and audit trail
-- (docs/SYSTEM_ARCHITECTURE.md's Revocation Service; see also
-- `repository::audit_log`'s module comment), and what "delete" means against
-- it is explicitly an open question with possible retention obligations
-- (docs/DESIGN_SUMMARY.md item 5). Blanket-deleting rows would settle that
-- question by accident, in a migration, which is not where it should be
-- settled.
--
-- `session_superseded` is different in kind, and that is exactly why it was
-- given its own event type rather than reusing `logout`. It records that an
-- access token rotated - a routine consequence of the refresh grant, not a
-- security event. At the documented 100k-session target it is written ~27.8
-- times a second, ~2.4M rows a day, and it is the only reason this table
-- grows without bound. Every security revocation type - `logout`,
-- `account_disabled`, `credential_revoked`, `account_recovered`,
-- `device_revoked` - is low-volume and is retained forever, untouched.
--
-- A partial index rather than a plain one on `occurred_at`: it indexes only
-- the rows the prune sweep will ever look at, so it stays proportional to the
-- retention window rather than to the whole table, and it does not slow
-- inserts of the audit-relevant types.
CREATE INDEX idx_revocation_events_supersession_occurred_at
    ON revocation_events (occurred_at)
    WHERE event_type = 'session_superseded';
