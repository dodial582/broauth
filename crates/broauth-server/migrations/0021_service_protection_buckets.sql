-- Rate-limiting design implementation (docs/RATE_LIMITING_DECISIONS.md
-- revision 2 section 2/3): the service-protection layer, replacing the
-- old `rate_limit_counters` `"...:global"` fixed-window bucket
-- (docs/RATE_LIMITING_SECURITY_MODEL.md RL-002 - that bucket was cheap
-- to trigger and, once triggered, denied every caller for up to a full
-- 60-second window with no gradual recovery).
--
-- A continuous-refill token bucket, one row per resource class ("cheap":
-- ordinary DB-bound work; "expensive": routes that trigger a real FROST
-- signing ceremony - register/finish, recovery/redeem). `tokens` and
-- `updated_at` are read-refilled-and-decremented atomically in one
-- `UPDATE ... RETURNING` (see `ServiceProtectionRepository::try_consume`),
-- the same single-round-trip atomicity discipline `rate_limit_counters`
-- already established - no separate check-then-act step exists here
-- either.
CREATE TABLE service_protection_buckets (
    resource_class  TEXT PRIMARY KEY,
    tokens          DOUBLE PRECISION NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
