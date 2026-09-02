-- OIDC/OAuth2 refresh_token grant (item 7 of the production-readiness
-- punch list - previously "no refresh tokens... explicitly out of scope",
-- `routes::oidc::token`'s own doc comment). Deliberately mirrors
-- `sessions`: the row's own `id` IS the opaque `refresh_token` value
-- handed to the client, not an independently-generated secret.
--
-- No unique constraint on `dpop_jkt` here, unlike `sessions`' own
-- `idx_sessions_dpop_jkt` - a real client that persists one long-lived
-- device DPoP keypair across multiple separate login sessions (very
-- plausible; RFC 9449 never requires a fresh key per authorization) would
-- otherwise hit a spurious insert conflict on its second, entirely
-- legitimate authorization_code exchange. Multiple concurrent refresh
-- tokens bound to the same key are allowed; what actually matters -
-- RFC 9449 SS5's own MUST - is enforced at redemption time instead: the
-- presented DPoP proof's jkt must exactly match *this specific row's*
-- own stored `dpop_jkt`, checked in `routes::oidc::token::token`.
--
-- No rotation-on-use (RFC 9700 SS2.2.2/SS4.14.2 requires sender-constrained
-- OR rotation for public clients, not both - DPoP binding alone already
-- satisfies the MUST, confirmed by reading the RFC text directly).
-- `revoked_at` still exists so an explicit logout/disable/recovery event
-- can kill it, same lifecycle shape as `sessions`.
CREATE TABLE refresh_tokens (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id      TEXT NOT NULL REFERENCES oauth_clients(client_id),
    dpop_jkt       TEXT NOT NULL,
    scope          TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ
);

CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens (user_id);
