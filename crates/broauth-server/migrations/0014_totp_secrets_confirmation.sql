-- Fixes a real security bug in Phase 3's original TOTP enrollment
-- (docs/DESIGN_DELTA.md item 71): a secret was active for login the
-- instant `POST /v1/auth/totp/enroll` returned, before the caller's
-- authenticator app had ever proven it actually received that secret -
-- a QR-scan failure or transcription error could permanently lock a user
-- out of their own account with no way back in except account recovery.
--
-- `confirmed_at IS NULL` means pending - not yet proven, not required by
-- `routes::login::login_finish`. `pending_expires_at` bounds how long an
-- unconfirmed secret stays confirmable at all: 10 minutes
-- (`routes::totp::confirm`), after which it is honestly dead, the same
-- "no scheduled cleanup job, rejected on next access, replaced by the
-- next real enroll attempt" pattern this codebase already uses elsewhere
-- (no background job system - see docs/DESIGN_DELTA.md item 29).
ALTER TABLE totp_secrets
    ADD COLUMN confirmed_at TIMESTAMPTZ,
    ADD COLUMN pending_expires_at TIMESTAMPTZ;
