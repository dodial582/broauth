-- `routes::recovery::redeem` records an `account_recovered` revocation
-- event alongside the sessions it revokes as part of recovery - the same
-- audit-trail treatment `logout`/`account_disabled` already get. Postgres
-- has no `ALTER CONSTRAINT`; the original CHECK is dropped and recreated
-- with the new value added, not silently widened to accept anything.
ALTER TABLE revocation_events DROP CONSTRAINT revocation_events_event_type_check;
ALTER TABLE revocation_events
    ADD CONSTRAINT revocation_events_event_type_check
    CHECK (event_type IN ('logout','device_revoked','credential_revoked','account_disabled','account_recovered'));
