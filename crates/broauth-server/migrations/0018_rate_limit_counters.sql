-- Fixes a real multi-instance gap: `tower::limit::RateLimitLayer` (the
-- previous implementation, docs/DESIGN_DELTA.md's rate-limiting entry)
-- holds its counter state in a private, in-process, synchronous struct
-- with no pluggable backend at all (confirmed by reading its own source,
-- `tower-0.5.3/src/limit/rate/service.rs` - not assumed infeasible
-- without checking) - a second instance has its own, independent budget,
-- so an attacker behind a load balancer gets `limit * instance_count`
-- effective requests, not `limit`. This table, and the middleware in
-- `src/rate_limit.rs` that replaced the `tower` layer stack entirely,
-- fix that by making every instance share one counter.
--
-- A fixed-window counter, the same algorithm `tower::limit::RateLimit`
-- itself actually used internally (confirmed by reading its `call`
-- method: `if now >= until { until = now + per; rem = num }` is exactly
-- a fixed window, not a sliding window or leaky bucket) - this migration
-- doesn't introduce a different rate-limiting algorithm, just makes the
-- same one's state shared. `window_start` is computed by the middleware
-- as `now` floor-divided by the tier's window length and aligned to the
-- Unix epoch, so every instance independently computes the *same*
-- window boundary for the *same* moment without needing to coordinate a
-- shared clock beyond what NTP already gives every real deployment.
--
-- `(bucket, window_start)` as the primary key is what makes
-- `INSERT ... ON CONFLICT (bucket, window_start) DO UPDATE SET count =
-- count + 1 RETURNING count` atomic and race-free across concurrent
-- requests on *any* instance, the same "real, atomic, database-level
-- guarantee, not a race-prone check-then-write" discipline this
-- codebase already applies everywhere else (e.g. `authorization_codes`'
-- single-use enforcement, `oauth_client_redirect_uris`' uniqueness).
--
-- No scheduled cleanup job exists in this codebase (docs/DESIGN_DELTA.md
-- already names this same honest limitation elsewhere) - old window rows
-- accumulate forever; a real deployment needs a periodic delete of rows
-- older than a few windows, not solved here.
CREATE TABLE rate_limit_counters (
    bucket        TEXT NOT NULL,
    window_start  TIMESTAMPTZ NOT NULL,
    count         BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, window_start)
);
