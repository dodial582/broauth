-- Rate-limiting design implementation (docs/RATE_LIMITING_DECISIONS.md
-- revision 2 section 4): recovery's lockout was a permanent,
-- unrecoverable block with no self-service path - the most severe
-- finding in docs/RATE_LIMITING_SECURITY_MODEL.md. Replaced with a
-- time-boxed lock, the same shape `users.locked_until` already
-- establishes for login, so both lockout mechanisms in this codebase
-- now share one pattern instead of two different ones.
--
-- Pre-release schema change (this project has not reached its GO
-- decision, docs/PRODUCTION_READINESS.md / docs/SECURITY_RELEASE_MATRIX.md)
-- - no production data exists to migrate, so a destructive column swap is
-- the honest, direct change rather than an additive-then-deprecated one.
ALTER TABLE recovery_secrets DROP COLUMN permanently_locked;
ALTER TABLE recovery_secrets ADD COLUMN locked_until TIMESTAMPTZ;
