-- docs/NEXT_PHASE_PLAN.md Phase 3: TOTP as a second factor alongside
-- OPAQUE, not a replacement. `secret_ciphertext` is real age ciphertext
-- (`age-encryption.org/v1` format), encrypted to this coordinator's own
-- `at_rest_identity` public key - the same "encrypt to yourself" pattern
-- `docs/OPERATIONS.md` already documents for the OPAQUE server config and
-- each signer's `KeyPackage`, applied here to a third kind of secret. The
-- raw TOTP secret is never written to disk in plaintext.
--
-- `last_used_step` is the mandatory TOTP replay cache
-- `docs/THREAT_MODEL.md` #6 already names as a non-optional requirement
-- ("the same non-optional pattern as the mandatory TOTP replay cache from
-- the original core research") - a monotonic RFC 6238 time-step counter,
-- not a set of seen codes: a code is only ever accepted once, and no
-- earlier-or-equal step number is ever accepted again, closing the
-- otherwise-real risk of the same captured code being replayed
-- repeatedly within its ~30-90 second validity window.
CREATE TABLE totp_secrets (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            UUID NOT NULL REFERENCES users(id),
    secret_ciphertext  BYTEA NOT NULL,
    last_used_step     BIGINT NOT NULL DEFAULT 0,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One TOTP secret per account, mirroring `recovery_secrets`' shape -
-- re-enrolling (`TotpSecretRepository::upsert`) replaces the row and
-- resets `last_used_step`, a deliberate rotation path gated behind an
-- existing `AuthenticatedSession` the same way recovery-secret rotation
-- is.
CREATE UNIQUE INDEX idx_totp_secrets_user_id ON totp_secrets (user_id);
