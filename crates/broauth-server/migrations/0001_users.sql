-- Deviation from docs/DATABASE_SCHEMA.md, documented here and in
-- docs/DESIGN_DELTA.md: that document deliberately left `users` with no
-- email/username column, reasoning "if one is ever added as a login *hint*...
-- would need its own index at that time, not speculatively now." That time is
-- now: OPAQUE's `credential_identifier` (docs/DESIGN_DELTA.md item 1) has to
-- be something the *client* can supply at both registration and login to
-- select which account - a server-generated UUID the client doesn't yet know
-- can't serve that purpose. `broauth-cli` already used email directly as
-- credential_identifier in practice; this migration makes that real in the
-- schema. `id` (UUID) remains the actual foreign-key-referenced identity
-- everywhere else - email is a login hint only, never a join key.
CREATE TABLE users (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email                  TEXT NOT NULL,
    opaque_envelope        BYTEA NOT NULL,
    account_status         TEXT NOT NULL DEFAULT 'active'
                             CHECK (account_status IN ('active','locked','disabled')),
    failed_login_attempts  INTEGER NOT NULL DEFAULT 0,
    locked_until           TIMESTAMPTZ,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX idx_users_email ON users (email);
-- Justification: login/start must look up a user by email (the credential
-- identifier a client actually has); this is the one query pattern
-- docs/DATABASE_SCHEMA.md's original text anticipated needing an index for.
