CREATE TABLE credentials (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_key_id      UUID NOT NULL REFERENCES device_keys(id) ON DELETE CASCADE,
    suite_id           TEXT NOT NULL DEFAULT 'ed25519-frost-v1',
    claims             JSONB NOT NULL,
    issuer_key_version INTEGER NOT NULL,
    issuer_signature   BYTEA NOT NULL,
    issued_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at         TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ
);

CREATE INDEX idx_credentials_user_id ON credentials (user_id);
CREATE INDEX idx_credentials_device_key_id ON credentials (device_key_id);
CREATE INDEX idx_credentials_expires_at ON credentials (expires_at) WHERE revoked_at IS NULL;
