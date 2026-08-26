-- New for the OIDC provider surface (docs/API_DESIGN.md's "OIDC Bridge"
-- sketch never specified a client registry - nothing like this existed
-- before). Dynamic Client Registration (RFC 7591) is out of scope; clients
-- are seeded manually for now.
CREATE TABLE oauth_clients (
    client_id          TEXT PRIMARY KEY,
    -- NULL for a public client (no secret to verify - PKCE is mandatory for
    -- every client regardless, per RFC 9700 SS2.1.1, so a missing secret
    -- never weakens the actual security guarantee).
    client_secret_hash TEXT,
    redirect_uris      TEXT[] NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
