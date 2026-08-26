CREATE TABLE audit_log (
    id           BIGSERIAL PRIMARY KEY,
    event_type   TEXT NOT NULL,
    subject_id   UUID,
    actor_id     UUID,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    details      JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX idx_audit_log_subject_id ON audit_log (subject_id);
CREATE INDEX idx_audit_log_occurred_at ON audit_log (occurred_at);
