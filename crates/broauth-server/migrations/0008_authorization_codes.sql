-- The `code` value itself is the primary key - it's what /v1/oidc/token
-- looks up directly, so there is no separate surrogate id to indirect
-- through. Single-use is enforced the same way SessionRepository::revoke
-- already enforces one-time state transitions: an UPDATE ... WHERE
-- consumed_at IS NULL, checked via rows_affected, not a separate read-then-
-- write race.
CREATE TABLE authorization_codes (
    code                  TEXT PRIMARY KEY,
    client_id             TEXT NOT NULL REFERENCES oauth_clients(client_id),
    user_id               UUID NOT NULL REFERENCES users(id),
    redirect_uri          TEXT NOT NULL,
    code_challenge        TEXT NOT NULL,
    -- Only S256 is accepted anywhere in this system - RFC 7636's "plain"
    -- method is not implemented, so it is not a valid value here either.
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    scope                 TEXT NOT NULL,
    nonce                 TEXT,
    expires_at            TIMESTAMPTZ NOT NULL,
    consumed_at           TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_authorization_codes_user_id ON authorization_codes (user_id);
-- Justification: DELETE /me's account-disable path (routes::session) will
-- need to invalidate any outstanding codes for a user, the same way it
-- already revokes every active session.
