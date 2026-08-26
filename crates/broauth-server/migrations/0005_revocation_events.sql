CREATE TABLE revocation_events (
    sequence_number  BIGSERIAL PRIMARY KEY,
    event_type       TEXT NOT NULL
                       CHECK (event_type IN ('logout','device_revoked','credential_revoked','account_disabled')),
    subject_id       UUID NOT NULL,
    occurred_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    set_payload      JSONB NOT NULL
);

CREATE INDEX idx_revocation_events_subject_id ON revocation_events (subject_id);
