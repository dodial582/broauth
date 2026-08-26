-- docs/NEXT_PHASE_PLAN.md Question 1 / Phase 2: an independently registered
-- recovery secret, separate from the OPAQUE password. OPAQUE gives the
-- server zero password knowledge by design (docs/THREAT_MODEL.md #1) - a
-- forgotten password cannot be reset the way a bcrypt-hash system resets
-- one. This table is the account's *second*, independently-registered
-- credential, following the pattern WhatsApp's Backup Key Vault and
-- Apple's iCloud Keychain escrow both use (docs/NEXT_PHASE_PLAN.md
-- Question 1's cited primary sources): rate-limited attempts against an
-- independently-held secret, then honest, permanent loss - never a
-- password-adjacent fallback that reintroduces what OPAQUE eliminates.
--
-- `secret_hash` is a fast SHA-256 hash, not Argon2/OPAQUE - the same
-- considered choice `oauth_clients.client_secret_hash` already makes
-- (docs/DESIGN_DELTA.md item 51's reasoning applies identically here): the
-- recovery secret is a high-entropy, server-generated random value, not a
-- human-memorable password, so it carries none of the offline-dictionary-
-- attack exposure Argon2 exists to defend against - a fast hash plus
-- constant-time comparison is the accepted practice for this category of
-- secret, not an inconsistency with the OPAQUE path.
CREATE TABLE recovery_secrets (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id),
    secret_hash         TEXT NOT NULL,
    failed_attempts     INTEGER NOT NULL DEFAULT 0,
    permanently_locked  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One recovery secret per account. Re-registering (`RecoverySecretRepository::upsert`)
-- replaces the row in place and resets attempt/lock state - a deliberate
-- rotation path, not a way to bypass a permanent lock via a fresh row: it
-- requires an existing DPoP-authenticated session to reach at all (see
-- routes::recovery::register), which a permanently-locked-out user does
-- not have.
CREATE UNIQUE INDEX idx_recovery_secrets_user_id ON recovery_secrets (user_id);
