-- The refresh grant supersedes a session: `SessionRepository::revoke_and_create`
-- revokes the previous session for a DPoP key and mints a replacement. Until
-- now it wrote no `revocation_events` row, so the feed
-- (`GET /v1/oidc/revocations`) did not carry the single most frequent way a
-- session stops being valid.
--
-- That was not a cosmetic gap. A resource server caching introspection
-- results has nothing to invalidate the superseded token, and was measured
-- returning 200 indefinitely for a token the issuer reported `active: false`
-- (docs/ACCESS_TOKEN_FORMAT.md). The only defence was capping cache entry
-- age, which costs `T/A` introspections per second - at 100,000 live tokens
-- and a 60s cap, 1,667/s, i.e. exactly what not caching costs.
--
-- `session_superseded` rather than reusing `logout`: a consumer should be
-- able to tell a security revocation (the user logged out, an admin disabled
-- the account, a credential was revoked) from a routine token rotation. They
-- warrant different handling - the first may deserve an alert or an audit
-- entry, the second is background noise that happens once per token lifetime
-- per session. Collapsing them would make the feed's other event types less
-- meaningful, not more convenient.
--
-- Postgres has no ALTER CONSTRAINT, so the CHECK is dropped and recreated
-- with the new value added - the same treatment migration 0012 gave
-- `account_recovered`, not a silent widening to accept anything.
ALTER TABLE revocation_events DROP CONSTRAINT revocation_events_event_type_check;
ALTER TABLE revocation_events
    ADD CONSTRAINT revocation_events_event_type_check
    CHECK (event_type IN ('logout','device_revoked','credential_revoked',
                          'account_disabled','account_recovered','session_superseded'));
