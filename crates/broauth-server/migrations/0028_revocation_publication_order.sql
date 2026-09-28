-- A cursor may advance only past committed publications. BIGSERIAL alone
-- allocates in insertion order, not commit order: T2 can commit a higher
-- sequence while T1 still holds a lower one, permanently hiding T1 from a
-- since=high consumer. Serialize publication BEFORE allocating any row's
-- default sequence value and hold the lock until the revocation commits.
-- The two-integer advisory namespace is separate from the one-bigint lock
-- used for per-DPoP-key refresh serialization. All current producers insert
-- one event per transaction; this short critical section adds no network I/O.
-- No event types or historic migrations are changed.
CREATE FUNCTION serialize_revocation_publication() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('broauth.revocation_events.publication'), 0);
    RETURN NULL;
END;
$$;
CREATE TRIGGER serialize_revocation_publication
BEFORE INSERT ON revocation_events FOR EACH STATEMENT
EXECUTE FUNCTION serialize_revocation_publication();
