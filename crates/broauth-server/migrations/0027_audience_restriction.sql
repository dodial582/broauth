-- Audience restriction (RFC 8707 resource indicators; RFC 9700 §2.3).
--
-- Access tokens are opaque session ids, so the audience is stored on the
-- session and reported by introspection as `aud`. A client names the resource
-- server it wants a token for with `resource` at `/authorize` and the token
-- endpoint; it is carried on the authorization code and the refresh token so
-- neither a code exchange nor a refresh can change it.
--
-- NULL means first-party: the token was requested with no resource, its
-- audience is the issuer itself, and only BroAuth's own endpoints accept it.
-- Existing rows are therefore all first-party, which is exactly what they
-- were: nothing before this migration could have requested a resource.
ALTER TABLE authorization_codes ADD COLUMN resource TEXT;
ALTER TABLE refresh_tokens ADD COLUMN resource TEXT;
ALTER TABLE sessions ADD COLUMN audience TEXT;
