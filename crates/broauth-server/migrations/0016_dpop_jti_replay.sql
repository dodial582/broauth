-- Fixes a real multi-instance gap: `JtiReplayCache` (docs/AUDIT_NOTES.md's
-- broauth-server section, consolidated gap list item 8) was an in-process
-- `HashMap` - a second `broauth-server` instance had no knowledge of a jti
-- a DPoP proof already used against the first, so a captured proof could
-- be replayed once per instance behind a load balancer. Existence of a
-- row for a given `jti` means it has been seen; `INSERT ... ON CONFLICT
-- (jti) DO NOTHING` (`repository::JtiReplayRepository::check_and_record`)
-- is the atomic, race-free "first use wins" check, shared by every
-- instance because they all write to the same table.
--
-- `seen_at` exists for table-growth management, not correctness: a DPoP
-- proof's own freshness check (`dpop::verify_fresh_dpop_proof`'s
-- `MAX_PROOF_AGE_SECONDS` window) already makes a jti outside that window
-- unusable regardless of whether this table remembers it, so rows past
-- that age are safe to prune. No scheduled cleanup job exists in this
-- codebase (the same honest limitation `docs/DESIGN_DELTA.md` already
-- notes for other counters) - a real, deliberately out-of-scope follow-up.
CREATE TABLE dpop_jti_replay (
    jti      TEXT PRIMARY KEY,
    seen_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
