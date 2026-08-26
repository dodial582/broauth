-- Driven by Dynamic Client Registration (RFC 7591, docs/DESIGN_DELTA.md
-- item 53): once clients can register themselves, two different clients
-- claiming the same redirect_uri is a real attack surface (a malicious
-- registration intercepting a legitimate client's authorization codes),
-- not something the single-manually-seeded-client Phase 3 schema needed to
-- prevent. A TEXT[] column cannot express "no element of this array may
-- also appear in another row's array" as a real, database-enforced
-- constraint - normalizing into a child table with its own UNIQUE index is
-- the correct fix, matching this project's existing preference for atomic,
-- database-level enforcement over an application-level check-then-insert
-- race (see authorization_codes' single-use enforcement).
ALTER TABLE oauth_clients DROP COLUMN redirect_uris;

CREATE TABLE oauth_client_redirect_uris (
    client_id    TEXT NOT NULL REFERENCES oauth_clients(client_id),
    redirect_uri TEXT NOT NULL,
    PRIMARY KEY (client_id, redirect_uri)
);

-- The actual cross-client uniqueness guarantee: no two rows anywhere in
-- this table may share a redirect_uri value, regardless of client_id.
CREATE UNIQUE INDEX idx_oauth_client_redirect_uris_uri ON oauth_client_redirect_uris (redirect_uri);
