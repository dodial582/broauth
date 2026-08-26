-- A deliberate, second, *weaker* session concept - see docs/DESIGN_DELTA.md
-- item 37 for why this can't just be the existing DPoP-bound `sessions`
-- table: GET /v1/oidc/authorize is reached via a real browser's top-level
-- navigation (a redirect from the relying party), which cannot attach a
-- custom DPoP header - there is no code path by which that request could
-- ever present one. This table authenticates nothing beyond "let this
-- browser skip the login page it already completed" - it is never checked
-- by any DPoP-protected endpoint, and never appears anywhere outside the
-- /v1/oidc/authorize flow.
CREATE TABLE browser_sessions (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID NOT NULL REFERENCES users(id),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
