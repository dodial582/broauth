-- Supports `prune::spawn_ephemeral_state_prune_task`, which ages out rows
-- that unauthenticated traffic creates and nothing else ever removed:
--
-- - `registration_flow_correlation` / `login_flow_correlation`: one row per
--   `register/start` / `login/start`, previously deleted only by the matching
--   `finish`, so every abandoned flow stayed forever. Rows older than
--   `FLOW_CORRELATION_TTL_SECONDS` are now refused by `take_*` and swept.
-- - `rate_limit_counters`: one row per client, per rate-limited route, per
--   window, legitimate traffic included. Only the current window is ever read.
--
-- Same reasoning as 0019 for `dpop_jti_replay`: the sweep filters on a
-- timestamp that no existing index covers, so without these each run would be
-- a sequential scan of exactly the tables it exists to keep small.
CREATE INDEX idx_registration_flow_correlation_created_at
    ON registration_flow_correlation (created_at);
CREATE INDEX idx_login_flow_correlation_created_at
    ON login_flow_correlation (created_at);
CREATE INDEX idx_rate_limit_counters_window_start
    ON rate_limit_counters (window_start);
