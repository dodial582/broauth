-- Account invalidation is a monotone version boundary. Re-enable never moves it
-- backwards. Every pending proof and operational grant captures this version.
ALTER TABLE users ADD COLUMN auth_epoch BIGINT NOT NULL DEFAULT 0 CHECK (auth_epoch >= 0);
ALTER TABLE sessions ADD COLUMN auth_epoch BIGINT NOT NULL DEFAULT 0;
ALTER TABLE refresh_tokens ADD COLUMN auth_epoch BIGINT NOT NULL DEFAULT 0;
ALTER TABLE browser_sessions ADD COLUMN auth_epoch BIGINT NOT NULL DEFAULT 0;
ALTER TABLE authorization_codes ADD COLUMN auth_epoch BIGINT NOT NULL DEFAULT 0;
ALTER TABLE login_flow_correlation ADD COLUMN auth_epoch BIGINT;
-- A refresh-token row owns an OAuth grant: client, subject, key and resource.
-- Access-token ownership must be recorded, never inferred from a shared key.
ALTER TABLE sessions ADD COLUMN refresh_token_id UUID REFERENCES refresh_tokens(id);
CREATE INDEX idx_sessions_refresh_token_id ON sessions(refresh_token_id) WHERE refresh_token_id IS NOT NULL;
ALTER TABLE revocation_events DROP CONSTRAINT revocation_events_event_type_check;
ALTER TABLE revocation_events ADD CONSTRAINT revocation_events_event_type_check
 CHECK (event_type IN ('logout','device_revoked','credential_revoked','account_disabled',
                       'account_recovered','session_superseded','account_locked','token_revoked'));
CREATE TABLE revocation_feed_state (
 singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
 generation UUID NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO revocation_feed_state(singleton) VALUES (TRUE);
-- Historical access tokens have no trustworthy client/grant association.
-- Upgrade deliberately forces reauthentication; it cannot guess ownership.
INSERT INTO revocation_events(event_type,subject_id,set_payload)
 SELECT 'logout',id,'{"reason":"revocation_schema_upgrade"}' FROM users
 WHERE EXISTS (SELECT 1 FROM sessions WHERE user_id=users.id AND revoked_at IS NULL)
    OR EXISTS (SELECT 1 FROM browser_sessions WHERE user_id=users.id)
    OR EXISTS (SELECT 1 FROM refresh_tokens WHERE user_id=users.id AND revoked_at IS NULL);
UPDATE users SET auth_epoch=auth_epoch+1;
UPDATE sessions SET revoked_at=now() WHERE revoked_at IS NULL;
UPDATE refresh_tokens SET revoked_at=now() WHERE revoked_at IS NULL;
DELETE FROM browser_sessions;
DELETE FROM authorization_codes;
DELETE FROM login_flow_correlation;
