-- Supports `prune::spawn_expired_token_prune_task`, which deletes token rows
-- more than `EXPIRED_TOKEN_RETENTION_SECONDS` past expiry. `sessions`,
-- `refresh_tokens`, `authorization_codes` and `browser_sessions` grew by one
-- row per login, refresh, authorization and browser sign-in, and nothing ever
-- removed one.
--
-- Same reasoning as 0019 and 0025: the sweep filters on `expires_at`, which no
-- existing index covers (each table indexes only `user_id`), so without these
-- every batch would scan the whole table it exists to keep small.
--
-- Operational note: on a large existing table a plain CREATE INDEX blocks
-- writes to that table until it finishes (seconds for about a million rows).
-- Where that is unacceptable, create these indexes by hand first with
-- `CREATE INDEX CONCURRENTLY` under exactly these names; `IF NOT EXISTS` then
-- makes this migration a no-op for them instead of failing.
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires_at ON refresh_tokens (expires_at);
CREATE INDEX IF NOT EXISTS idx_authorization_codes_expires_at ON authorization_codes (expires_at);
CREATE INDEX IF NOT EXISTS idx_browser_sessions_expires_at ON browser_sessions (expires_at);
