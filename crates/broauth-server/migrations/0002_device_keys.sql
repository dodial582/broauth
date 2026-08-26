CREATE TABLE device_keys (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_pk         BYTEA NOT NULL UNIQUE,
    attestation_data  JSONB,
    enrolled_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at      TIMESTAMPTZ,
    revoked_at        TIMESTAMPTZ
);

CREATE INDEX idx_device_keys_user_id ON device_keys (user_id);
