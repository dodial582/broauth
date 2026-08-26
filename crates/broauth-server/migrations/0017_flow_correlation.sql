-- Fixes a real multi-instance gap: `FlowCorrelation` (docs/AUDIT_NOTES.md's
-- broauth-server section) held registration/login handshake state in
-- in-process `HashMap`s. A real deployment's `register/start` and
-- `register/finish` (or `login/start`/`login/finish`) calls can land on
-- *different* instances behind a load balancer - the second call needs
-- the correlation state the first call produced, which a second
-- instance's own empty in-process map never has. These two tables are
-- that state, shared because every instance reads/writes the same
-- database - the "take" semantics (`FlowCorrelationRepository::take_registration`/
-- `take_login`, `DELETE ... RETURNING`) are unchanged from the original
-- in-process design, just now atomic across instances via Postgres
-- itself rather than a single process's mutex.
--
-- Registration needs only the email being registered - `opaque-ke`'s
-- server side holds no cryptographic state between `ServerRegistration::start`
-- and `::finish` (confirmed by reading its actual API, per
-- docs/DESIGN_DELTA.md item 7's original finding, unchanged by this
-- migration).
CREATE TABLE registration_flow_correlation (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email       TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Login genuinely does carry real intermediate AKE state
-- (`broauth_opaque::ServerLoginState`) that must survive between
-- `login/start` and `login/finish` - `server_login_state` is real
-- `ServerLogin::serialize()` output (a new, real addition to
-- `broauth-opaque`'s public API this migration required - see
-- docs/DESIGN_DELTA.md), not a re-derivation of anything. `user_id` is
-- nullable, not a sentinel value, matching the original in-process
-- design exactly: `NULL` means "no account exists for the email in this
-- login attempt," carried through explicitly so `login/finish` can
-- refuse to authenticate a nonexistent user even if something upstream
-- of it ever got that wrong, belt-and-suspenders alongside OPAQUE's own
-- `None`-record handling.
CREATE TABLE login_flow_correlation (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id              UUID REFERENCES users(id),
    server_login_state   BYTEA NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
