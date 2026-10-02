-- ============================================================================
-- BREAKING OPERATIONAL CHANGE: THIS MIGRATION LOGS EVERY USER OUT.
--
-- The last statements below revoke every live session and refresh token and
-- delete every browser session, authorization code and in-flight login. On a
-- deployment with real users that is a FORCED GLOBAL LOGOUT at the moment the
-- migration runs: every signed-in user is signed out, every mobile or API
-- client holding a refresh token must re-authenticate, and any login in
-- progress fails and must be restarted.
--
-- Why it is deliberate and not avoidable: before this migration an access
-- token had no recorded owner - `sessions` had no `refresh_token_id`, so
-- there is no trustworthy way to decide which OAuth grant an existing token
-- belongs to. Revocation that cannot name the grant it is revoking is not
-- revocation. The honest upgrade is to force reauthentication once rather
-- than to guess ownership for tokens minted before ownership was recorded.
--
-- IT CANNOT BE ROLLED BACK BY RE-RUNNING ANYTHING. `revoked_at` timestamps
-- and the deleted rows are gone; re-running this file, or reverting the
-- application to the previous version, does not bring a single session back.
-- The only way back is restoring the database from a backup taken BEFORE the
-- migration - which also loses every revocation recorded since.
--
-- What operators must tell users, before running it: "you will be signed out
-- and must sign in again; anything half-finished in a login or consent screen
-- must be started over." Schedule it accordingly. See docs/OPERATIONS.md and
-- docs/RUNBOOK.md.
-- ============================================================================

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
