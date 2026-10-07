# Revocation completeness: local source and runtime evidence

## Scope and identity

This is a local repair/audit based on source commit
`11dab01a999a0e8746de3b96702a3f963adf1ebe`, tree
`c15e1b06e414a1cb4fa9b6171baefa1ecd90e135`. These were read from Git;
remote main, GitHub billing and CI were not queried. The working branch is
`local/revocation-completeness-z0wxu0t7`. Nothing was pushed, published or
changed on GitHub. This document does not establish production readiness.

Tracked source was edited only in `/tmp/broauth-revocation-z0wxu0t7/source`. The older dirty
worktree and the preserved deployment were excluded. Two fresh Compose
projects, `broauthrevz0wxu0t7` (base) and `broauthrevz0wxu0t7fixed` (candidate),
use separate databases, signer shares, coordinator secrets, volumes and
generated credentials. Their issuer ports are loopback 18280 and 18290;
cached API ports are 18400 and 18410; uncached controls are 18401 and 18411.
These are test fixture choices, not product defaults. No Docker volumes were
deleted. Full logs and private fixture inputs are retained under the evidence
directory above; essential conclusions and measurements are embedded below.

Evidence classes used here: **SOURCE** = inspected implementation; **LIVE** =
real HTTP/browser/Postgres observation; **TEST** = controlled regression;
**INFERENCE** = consequence requiring stated assumptions; **UNKNOWN** = not
established. A passing controlled race test is not a live browser reproduction
or protocol-conformance result.

## Part 0: premise

Allowed `revocation_events.event_type` values, read from the migrations:

| Migration | CHECK values/change |
| --- | --- |
| `0005_revocation_events.sql:4` | `logout`, `device_revoked`, `credential_revoked`, `account_disabled` |
| `0012_revocation_events_account_recovered.sql:9` | Adds `account_recovered` |
| `0023_revocation_events_session_superseded.sql:28` | Adds `session_superseded` |
| `0024_revocation_events_supersession_retention.sql:25` | Partial retention index; does not change the CHECK |

The resulting allowed set has six values. No new event type was required.
The new migration 0028 changes publication ordering, not event vocabulary.

**SOURCE, base:** `crates/broauth-server/src/routes/admin.rs:60–112`,
`disable_user`, disables the account, revokes sessions and refresh tokens,
deletes browser sessions and writes the admin audit, but **does not publish a
revocation event**. `routes/session.rs:89–124`, `delete_me`, **does** publish
`account_disabled`; its separate repository calls are not one transaction.
Thus the missing-admin-event premise is correct; claiming both paths omit
events would be incorrect. Reproduce the base readings with
`git show 11dab01a999a0e8746de3b96702a3f963adf1ebe:<path>`.

## Part 1: invalidation matrix

Here a *dead access token* means one whose authoritative introspection is
inactive. Changing a related login credential is not automatically equivalent
to revoking an already-issued session. Cached verifiers invalidate by
`subject_id`, not by inspecting `set_payload`; a subject flush can therefore
evict another still-valid token, which fresh introspection may accept again.

| Path | Base feed / transaction | Uncached observation | Cached observation / gap | Candidate |
| --- | --- | --- | --- | --- |
| Admin disable | No event; separate writes (`routes/admin.rs:60–112`) | Existing revoked API token becomes inactive/401 | **GAP:** cached token remains accepted, subject to age/expiry/outage rules | Shared disable transaction publishes `account_disabled` with the disabled user's ID and optional admin actor |
| Self-disable / `DELETE /v1/me` | `account_disabled`, separate writes (`routes/session.rs:89–124`) | Successful operation revokes sessions; even an event-write failure may already have disabled/revoked the account | Normal event poll evicts; **GAP:** failed event write leaves dead tokens cached | State, grants and event in the same transaction; injected failure rolls everything back |
| Account recovery | `account_recovered`, same transaction (`routes/recovery.rs:196–294`) | Existing sessions inactive/401 | Healthy event polling evicts, subject to common cursor/consumer defects below | Producer unchanged; ordering and consumer repairs apply. Existing browser cookies are not deleted by recovery: a separate grant-lifecycle limitation |
| Explicit revoke | `/v1/token/revoke` writes `logout` for the presented first-party session, non-atomically (`routes/session.rs:23–49`) | That session is revoked; an external-audience API token is rejected by the extractor before the revoke (401) | **GAP on event-write failure** for the actually revoked session; no successful external-token revocation API exists | Presented-session write and event are transactional; external-token support is not added |
| Refresh supersession | `session_superseded`, same transaction (`repository/sessions.rs:143–211`) | Old session for the DPoP key is inactive/401 | Normal same-user case evicts. **Repository defect:** event uses the replacement user's ID rather than the old row's owner | `RETURNING id,user_id`; publish the old owner's subject. Real SQL regression, not a proved cross-account browser exploit |
| Logout | RP `/logout` only clears RP-local state (`examples/rp-app/server.mjs:260–264`). First-party logout uses explicit revoke above | Other API sessions remain active | Subject event flush does not make a still-valid external API token dead: subsequent introspection accepts it | No logout-all or browser end-session protocol is introduced |
| Natural expiry | No event; `sessions.expires_at` and introspection `exp` (`routes/oidc/token.rs:21`, `repository/sessions.rs:59`, `routes/oidc/introspect.rs`) | Inactive once DB expiry is reached | Ordinary cache hits check `exp`. **GAP:** delayed active response, captured fallback or Python follower could bypass a fresh expiry check | Recheck finite/unexpired `exp` on response and immediately before cache reuse, including followers/fallback |
| Failed-login lockout | No event. Five failures set `failed_login_attempts`/`locked_until`; they do not revoke sessions (`routes/login.rs:19–20,225–239`, `repository/users.rs`) | Existing API token stays active | Existing API token stays active. This is login throttling, not session revocation | Semantics unchanged; a policy requiring lockout to revoke sessions is not implemented |
| Ordinary credential/device revoke | Allowed event names exist; ordinary credential/device repositories expose creation, not a revoke endpoint (`repository/credentials.rs`, `device_keys.rs`; route inventory) | No implemented operation to test; credential expiry is not session expiry | **UNIMPLEMENTED**, not a proved stale-cache path | No new credential/device-management feature |
| Admin-credential revoke | `credential_revoked` with **admin ID**, denylist and event are separate writes (`routes/admin.rs:228–253`, `admin.rs:109–114`) | Admin requests consult denylist and reject credential; unrelated user API token stays active | Ordinary-user caches are not admin-credential verifiers. **Atomicity gap:** failed event insert leaves committed denylist change | Denylist and event in one transaction. Live credential reuse becomes 401; user API token remains valid |
| Token producer finishing after disable | Session lookup checks only revoked/expiry at base (`repository/sessions.rs:59–60`); producers read account status before later insert (`routes/login.rs`, `routes/oidc/token.rs`) | A late unrevoked row can pass the base lookup despite disabled account | An event already consumed cannot invalidate a future cache insertion | Lookup also refuses disabled account. Controlled real-DB model; issuance/re-enable serialization is still incomplete |

Common lag limits are defined in Part 4, not simply “one poll interval.”
The schema's `account_status='locked'` value is likewise not a session
revocation predicate; the automatic lock path uses `locked_until`. Expired-row
cleanup removes already-expired sessions, so local `exp` covers that case.
Malformed tokens, wrong audience/key/proof and DPoP replay reject the request
without revoking the underlying token. Direct operator changes/deletions in
the database are not product invalidation APIs and do not automatically
publish events. Rotating an issuer signing key does not itself revoke opaque
UUID session references. Those distinctions follow the session lookup,
introspection and DPoP predicates, not the event names.

## Additional feed/consumer defects

**LIVE, base publication loss:** BIGSERIAL orders sequence allocation, not
commit. Holding insertion 3 uncommitted, committing insertion 4, reading feed
through 4, then committing 3 leaves `since=4` empty although row 3 now exists.
`baseline-cursor-order.json` preserves the complete sanitized SQL/HTTP probe.
Migration 0028 adds a BEFORE STATEMENT INSERT trigger acquiring a
transaction-scoped advisory lock **before default sequence allocation**.
Publication visibility then follows that serialization. The two-integer
advisory namespace is distinct from the existing bigint DPoP-key refresh lock.
Rollback still creates legal sequence holes. This does not repair consumer
cursors that already skipped historical publications; rollout requires fresh
consumer cache/cursor state. Publication-lock contention and failure-under-load
are unmeasured.

**TEST, base consumers:** both Node/Python infer retention loss from integer
holes in a successful page, repeatedly resetting a since=0 cursor. Both can
keep entries while an initial head seek skips their invalidation; insert a
late active introspection response after consuming an event; and serve a
captured stale fallback after its entry was evicted. Polls can overlap cursor
updates. Python coalesced followers could return expired entries. The repair
serializes poll chains, treats issuer HTTP 409 as the rebuild signal, clears
and fences successful head seeks/rebuilds, fences async issuer responses with
an invalidation generation, and checks entry identity/age/expiry at reuse.
An unrelated subject event can conservatively fence an in-flight valid token
and return retryable 503; that availability/load trade-off is unmeasured.

No historical migration was edited. Two new SQLx describe files were obtained
from the compiler against the isolated migrated database; offline builds use
them. Server route shapes, account-lock semantics and event vocabulary remain
as enumerated above.

## Browser method and reproducibility

`scripts/revocation-browser.py` is the committed Chromium/WebDriver harness.
It uses the real shipped WASM registration/login and real `openid-client`
authorization-code/DPoP flow. Admin disable uses the real admin UI. Self
disable, recovery, lock and first-party logout use browser JavaScript against
the real public API; there is no invented product self-delete page. A
disposable copy of the RP additionally calls an uncached API with another
fresh proof and retains the old token deliberately for refresh supersession.
The product RP is not edited. Native HTTP challenge responses are preserved
rather than represented as the RP's generic error page.

The fixture directory must contain `fixture.json` (project, issuer, audience,
uncached_api, P_ms, A_ms, env_file, source identity), `compose.yml`, private
`client-secrets.json` (feed/introspection credentials), `admin-fixture.json`
(admin_id, header_file, seed_file), `owned-api-processes.json` (cached/uncached
PIDs) and `rp-fixture/node_modules`. Generate keys with the existing
`scripts/init-secrets.sh` in a new fixture directory, run a fresh DKG, and
bootstrap a fresh admin using `admin-setup`; never copy preserved keys or DB
volumes. The harness verifies the exact project labels, coordinator's published
loopback issuer port and API process command paths before any HTTP operation.
Generated input files and browser profiles are private, untracked state.

Example commands, from this task checkout:

```sh
python3 scripts/revocation-browser.py --fixture /tmp/broauth-revocation-z0wxu0t7/fixed --case admin-disable --observe-seconds 20 --after-poll
python3 scripts/revocation-browser.py --fixture /tmp/broauth-revocation-z0wxu0t7/fixed --case self-disable-fault --observe-seconds 12
node --test examples/protected-api/test/*.test.mjs
python3 -m unittest discover -s examples/protected-api/test -v
SQLX_OFFLINE=true cargo test --locked -p broauth-server --test revocation_atomicity_tests
```

Rust SQLx tests need DATABASE_URL pointing to a **disposable** Postgres; they
create/migrate separate test databases. No database credential is in these
commands or the report. Full workspace tests additionally require the default
policy WASM build, as specified by `scripts/check-policy-sandbox.sh`.
Browser lock testing respects native 429 Retry-After without raising limits.
The admin-credential case revokes that fixture's bootstrap credential; run it
last or bootstrap another fresh fixture admin. Expiry shortens only the
fixture user's DB sessions to 12 seconds and does not alter the shipped
3600-second access-token lifetime.

HTTP samples are approximately 0.5 seconds apart plus browser, RP, API and
uncached-control work. The event commits somewhere between mutation start
and observed HTTP/UI completion. Last 200 and first 401 bracket observations,
not the exact instant a verifier switched. The maximum measured sample is
**not** a bound on all future executions. Tests share a host with builds; no
performance/capacity claim follows from them. Warmup counters are exact per
case only when no other client uses that API in the interval; contaminated
baseline intervals are explicitly labeled in the raw records.

## Part 4: guarantee and remaining limits

Definitions in seconds: P = configured polling interval; A = max cache age;
S = maximum age of the last successful poll (default 2P); E = permitted
stale-if-error age from last verification (default 60); T = token expiry;
J = maximum scheduler delay; Df = maximum transport and pagination drain;
Di = maximum delay of an introspection begun before invalidation; C = bound
on relevant clock error. J, Df, Di and C are **UNKNOWN** for a production
deployment. Node requests have no application-level timeout in this example.
Python introspection requests specify 5 seconds and feed requests 10 seconds;
these library timeouts alone do not prove an end-to-end wall-clock bound.

**INFERENCE, healthy feed, already-cached token, matching published event:**
at admission, the idealized acceptance window from commit is bounded by
`min(P + J + Df, A_remaining, T_remaining) + C`. This requires publication
continuity, successful polling, a finite drain bound and a functioning clock;
it is not established as an unconditional SLA. A request already admitted may
finish after revocation; cancellation of ongoing application work is absent.

**INFERENCE, missing event:** existing-entry reuse is bounded by remaining A
and expiry, then authoritative introspection, provided the authority correctly
rejects that token. If a pre-invalidation response arrives late without any
delivered event to fence it, the response delay Di must also be accounted for.
Expiry is still checked at response/use. **Outage:** normal hits can persist
until feed age S; error/budget fallback can persist up to age E from last
verification, always subject to A/expiry/entry identity. S and E are not added
to P as a single certified deadline. Feed recovery backoff, page backlog,
clock changes and delayed responses prevent a universal finite number here.

**Customer sentence:** “A revoked token stops being accepted within X” has
**X = UNKNOWN as an unconditional service guarantee**. Healthy local browser
measurements below establish observed bounds for the tested stack only.
The report cannot honestly substitute P=5 seconds for X. External-token
explicit revoke/logout-all is unimplemented; lockout does not revoke grants;
credential/device revoke is unimplemented; account recovery leaves browser
cookies alive; issuance concurrent with disable/re-enable is not fully
serialized. These limitations cannot be rounded out of a customer promise.

**SOURCE/UNKNOWN, restore:** `routes/oidc/revocations.rs:216–252` checks cursor
ahead/behind only when feed bounds exist. An empty restored feed may return
200 to an old positive cursor. Bounds and page are separate READ COMMITTED
queries, and there is no durable feed-generation/restore identifier. A restore
that reuses sequence values is not covered by the new publication trigger.
DR/epoch-aware revocation correctness remains unproved. No restored/preserved
runtime was exercised or changed in this task.

Python has controlled regression evidence, not a real-process cached browser
API run. Cross-user key reuse and issuance-after-disable tests establish
repository behavior using real SQL, not a full browser exploit. A complete
live fault/restore/concurrency sweep and a production worst-case measurement
remain **UNKNOWN**; this report does not claim every possible execution proved.

## Part 5: report-only findings

**SOURCE, metadata SQL:** discovery and JWKS handlers themselves only read
state, but `routes/mod.rs:145–146` puts them in the default limiter group.
`rate_limit.rs:475–499` calls actor-counter UPSERT and service protection;
`repository/rate_limit_counters.rs:29–43` is one SQL statement;
`repository/service_protection.rs:58–88` issues bucket INSERT/ON CONFLICT and
the locking consume CTE/UPDATE. The normal routed request therefore executes
**three SQL statements**, generally two counter updates and one no-op ensure
after initialization. It is not necessarily three changed rows. For admitted
aggregate metadata traffic M requests/second this means **3M limiter SQL
statements/second**, including contention on the shared service bucket.
WAL bytes, CPU, latency and monetary cost are unmeasured here. Limits can also
reject metadata clients; this is not a capacity benchmark.

The premise “every resource server polls JWKS” is **false for the shipped
opaque-token Node/Python examples**: their verifiers introspect and optionally
poll the revocation feed; they do not fetch JWKS. The OIDC RP uses discovery/
JWKS for ID-token verification. Third-party clients' metadata fetch/caching
rates are unknown. No limiter or metadata-cache change was made or proposed.

**SOURCE + CONFIG, HA port collision:** combining base +
`docker-compose.ha.yml:38` + `docker-compose.lb.yml:31` merges B's published
ports to both 8081:8080 and 8082:8080 while nginx also publishes 8081:80.
Native Compose config exit was 0 after supplying the required HA identity
alias from this fixture's generated coordinator key (value withheld). The
configuration therefore has conflicting host bindings when both services
start; no HA start was attempted. Smallest port remedy: make the LB overlay
**replace B's published port list with 8082:8080 only**. It was not applied.
That would resolve this collision, not prove all HA/TLS/secret prerequisites.
The first config attempt exited 1 because `BROAUTH_AGE_IDENTITY` was unset;
the generated template instead supplies `BROAUTH_COORDINATOR_AGE_IDENTITY`.
Only subprocess environment was mapped for the successful inspection.

## Evidence records

The following generated sections preserve native exits, event/state summaries,
measurement brackets and input hashes. They must be interpreted with the
scope and limitations above. No secret/session-token values are included.

### Native local gates

Full-log root: `/tmp/broauth-revocation-z0wxu0t7/logs/`. Native commands were not piped through presentation filters. SQLx Cargo gates used SQLX_OFFLINE=true and only the isolated database; its credential stayed out of output.

| Gate | Native command | Exit | Full log |
| --- | --- | --- | --- |
| baseline-rust-tests-r3 | `cargo test --locked -p broauth-server --test revocation_atomicity_tests -- --nocapture` | 101 | `baseline-rust-tests-r3.log` |
| baseline-node-revocation-races | `node --test examples/protected-api/test/revocation-races.test.mjs` | 1 | `baseline-node-revocation-races.log` |
| baseline-python-revocation-races | `python3 -m unittest discover -s examples/protected-api/test -p test_revocation_races.py -v` | 1 | `baseline-python-revocation-races.log` |
| final-fmt | `cargo fmt --all -- --check` | 0 | `final-fmt.log` |
| final-clippy | `cargo clippy --locked --workspace --all-targets -- -D warnings` | 0 | `final-clippy.log` |
| final-workspace-tests | `cargo test --locked --workspace` | 101 | `final-workspace-tests.log` |
| policy-guest-build | `cargo build --locked --release --target wasm32-unknown-unknown --manifest-path crates/policies/default-policy/Cargo.toml --target-dir crates/policies/default-policy/target` | 0 | `policy-guest-build.log` |
| final-workspace-tests-r2 | `cargo test --locked --workspace` | 0 | `final-workspace-tests-r2.log` |
| post-review-node | `node --test examples/protected-api/test/contract.test.mjs examples/protected-api/test/revocation-races.test.mjs examples/protected-api/test/verifier.test.mjs` | 0 | `post-review-node.log` |
| post-review-python | `python3 -m unittest discover -s examples/protected-api/test -v` | 0 | `post-review-python.log` |
| final-verifier-guard | `bash scripts/check-verifier-tests.sh` | 0 | `final-verifier-guard.log` |
| browser-script-final-compile | `python3 -m py_compile scripts/revocation-browser.py` | 0 | `browser-script-final-compile.log` |
| sqlx-describe-live | `cargo check --locked -p broauth-server --all-targets` | 0 | `sqlx-describe-live.log` |
| final-image-build | `docker build --network=host -f /tmp/broauth-revocation-z0wxu0t7/Dockerfile.fixed -t broauthrev-z0wxu0t7:fixed .` | 0 | `final-image-build.log` |
| final-no-secrets | `bash scripts/check-no-secrets.sh` | 0 | `final-no-secrets.log` |

Base regression totals: Rust 0/9, Node 0/5, Python 0/6 passed; these were assertion failures. The later added poll-serialization tests were falsified separately. Final workspace native exit 0: **288 passed, 0 failed, 38 ignored, 0 filtered out** across 83 summaries. Its earlier run exited 101 (four sandbox tests lacked the built guest); building the existing policy prerequisite exited 0 and the complete rerun passed. Final Node: **27 passed**, Python: **24 passed**, neither skipped. The verifier guard independently included both new files. The guard itself prints a condensed view; the full raw suites above were independently run/read.

### Individual falsification

One semantic repair was undone at a time in the isolated checkout; the matching assertion failed with native 101 (Rust) or 1 (Node/Python), then restored byte-for-byte and rerun with exit 0. No Git history was rewritten. The shared disable transaction has separate event-failure and audit-failure checks. Subsequent Rust/Python comment clarifications changed no executable behavior; the final native gates above cover the resulting source.

| Check | Native target command | RED | Restored GREEN | Logs |
| --- | --- | --- | --- | --- |
| admin-event | `cargo test --locked -p broauth-server --test revocation_atomicity_tests admin_disable_emits_account_disabled -- --nocapture` | 101 | 0 | `falsify-admin-event-red.log`, `falsify-admin-event-green.log` |
| disable-transaction | `cargo test --locked -p broauth-server --test revocation_atomicity_tests disable_event_failure_rolls_back -- --nocapture` | 101 | 0 | `falsify-disable-transaction-red.log`, `falsify-disable-transaction-green.log` |
| disable-audit-transaction | `cargo test --locked -p broauth-server --test revocation_atomicity_tests admin_disable_audit_failure_rolls_back -- --nocapture` | 101 | 0 | `falsify-disable-audit-transaction-red.log`, `falsify-disable-audit-transaction-green.log` |
| logout-transaction | `cargo test --locked -p broauth-server --test revocation_atomicity_tests logout_event_failure_rolls_back -- --nocapture` | 101 | 0 | `falsify-logout-transaction-red.log`, `falsify-logout-transaction-green.log` |
| admin-credential-transaction | `cargo test --locked -p broauth-server --test revocation_atomicity_tests admin_credential_event_failure_rolls_back -- --nocapture` | 101 | 0 | `falsify-admin-credential-transaction-red.log`, `falsify-admin-credential-transaction-green.log` |
| superseded-owner | `cargo test --locked -p broauth-server --test revocation_atomicity_tests supersession_invalidates_the_owner_of_the_old_session -- --nocapture` | 101 | 0 | `falsify-superseded-owner-red.log`, `falsify-superseded-owner-green.log` |
| disabled-account-lookup | `cargo test --locked -p broauth-server --test revocation_atomicity_tests disabled_user_cannot_authenticate_a_late_created_session -- --nocapture` | 101 | 0 | `falsify-disabled-account-lookup-red.log`, `falsify-disabled-account-lookup-green.log` |
| publication-order | `cargo test --locked -p broauth-server --test revocation_atomicity_tests feed_sequence_order_cannot_skip_a_late_commit -- --nocapture` | 101 | 0 | `falsify-publication-order-red.log`, `falsify-publication-order-green.log` |
| node-gaps | `node --test '--test-name-pattern=rolled-back sequence gaps' examples/protected-api/test/revocation-races.test.mjs` | 1 | 0 | `falsify-node-gaps-red.log`, `falsify-node-gaps-green.log` |
| node-startup | `node --test '--test-name-pattern=first cache insertion' examples/protected-api/test/revocation-races.test.mjs` | 1 | 0 | `falsify-node-startup-red.log`, `falsify-node-startup-green.log` |
| node-active-fence | `node --test '--test-name-pattern=fences a previously started' examples/protected-api/test/revocation-races.test.mjs` | 1 | 0 | `falsify-node-active-fence-red.log`, `falsify-node-active-fence-green.log` |
| node-fallback-fence | `node --test '--test-name-pattern=stale-if-error fallback' examples/protected-api/test/revocation-races.test.mjs` | 1 | 0 | `falsify-node-fallback-fence-red.log`, `falsify-node-fallback-fence-green.log` |
| node-expiry | `node --test '--test-name-pattern=expired token cannot enter' examples/protected-api/test/revocation-races.test.mjs` | 1 | 0 | `falsify-node-expiry-red.log`, `falsify-node-expiry-green.log` |
| node-poll-order | `node --test '--test-name-pattern=delayed poll cannot overlap' examples/protected-api/test/revocation-races.test.mjs` | 1 | 0 | `falsify-node-poll-order-red.log`, `falsify-node-poll-order-green.log` |
| python-startup | `python3 -m unittest -v test_revocation_races.RevocationRaceTest.test_initial_seek_drops_entries_inserted_while_it_was_pending` | 1 | 0 | `falsify-python-startup-red.log`, `falsify-python-startup-green.log` |
| python-gaps | `python3 -m unittest -v test_revocation_races.RevocationRaceTest.test_rollback_sequence_gap_advances_cursor_without_cache_flush` | 1 | 0 | `falsify-python-gaps-red.log`, `falsify-python-gaps-green.log` |
| python-active-fence | `python3 -m unittest -v test_revocation_races.RevocationRaceTest.test_feed_event_fences_late_active_introspection` | 1 | 0 | `falsify-python-active-fence-red.log`, `falsify-python-active-fence-green.log` |
| python-fallback-fence | `python3 -m unittest -v test_revocation_races.RevocationRaceTest.test_feed_event_fences_captured_stale_fallback` | 1 | 0 | `falsify-python-fallback-fence-red.log`, `falsify-python-fallback-fence-green.log` |
| python-expiry | `python3 -m unittest -v test_revocation_races.RevocationRaceTest.test_expired_active_introspection_is_refused` | 1 | 0 | `falsify-python-expiry-red.log`, `falsify-python-expiry-green.log` |
| python-follower-expiry | `python3 -m unittest -v test_revocation_races.RevocationRaceTest.test_expiry_is_checked_after_coalesced_wait` | 1 | 0 | `falsify-python-follower-expiry-red.log`, `falsify-python-follower-expiry-green.log` |
| python-poll-order | `python3 -m unittest -v test_revocation_races.RevocationRaceTest.test_poll_cursor_updates_are_serialized` | 1 | 0 | `falsify-python-poll-order-red.log`, `falsify-python-poll-order-green.log` |

### Browser observations

Elapsed times below are measured from observed mutation completion, except expiry which uses the end of warmup. Values are rounded to six decimal places; full JSON logs retain the original values. “upper from start” includes the mutation/UI interval and bounds the observed rejection relative to an unknown commit instant. An expiry countdown is not a post-expiry lag. No-death cases remain 200 in both modes by current semantics, not because revocation failed.

| Run / native exit | P / A (seconds) | Mutation HTTP | Cached last 200 / first 401 (s) | Upper from mutation start (s) | Uncached HTTP set | DB status; active/revoked sessions; browser/refresh | Relevant event rows; feed HTTP | Full log |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| baseline-browser-admin-r4 / 1 | 5 / 3600 | 202 | 3593.545798 / 3594.268335 | — | 401 | disabled; 0/2; UNRECORDED/UNRECORDED | none for test subject; 200 | `baseline-browser-admin-r4.log` |
| baseline-browser-self-fault-r4 / 1 | 5 / 3600 | 500 | 29.753870 / — | — | 401 | disabled; 0/3; UNRECORDED/UNRECORDED | none for test subject; 200 | `baseline-browser-self-fault-r4.log` |
| baseline-browser-self-normal / 0 | 5 / 3600 | 202 | 1.260718 / 1.799141 | — | 401 | disabled; 0/3; UNRECORDED/UNRECORDED | account_disabled#9; 200 | `baseline-browser-self-normal.log` |
| baseline-browser-recovery / 0 | 5 / 3600 | 201 | 3.067862 / 3.638042 | — | 401 | active; 0/3; UNRECORDED/UNRECORDED | account_recovered#7; 200 | `baseline-browser-recovery.log` |
| baseline-browser-refresh / 0 | 5 / 3600 | 200 | 2.865633 / 3.404386 | — | 401 | active; 2/1; UNRECORDED/UNRECORDED | session_superseded#8; 200 | `baseline-browser-refresh.log` |
| baseline-browser-logout / 0 | 5 / 3600 | 204 | 11.548688 / — | — | 200 | active; 2/1; UNRECORDED/UNRECORDED | logout#10; 200 | `baseline-browser-logout.log` |
| baseline-browser-external-revoke / 0 | 5 / 3600 | 401 | 11.553134 / — | — | 200 | active; 2/0; UNRECORDED/UNRECORDED | none for test subject; 200 | `baseline-browser-external-revoke.log` |
| baseline-browser-lock-r3 / 0 | 5 / 3600 | 401 | 11.985571 / — | — | 200 | active; 3/0; 1/1 | none for test subject; 200 | `baseline-browser-lock-r3.log` |
| baseline-browser-admin-credential / 0 | 5 / 3600 | 202 | 11.515416 / — | — | 200 | active; 2/0; 1/1 | credential_revoked#11; 200 | `baseline-browser-admin-credential.log` |
| fixed-browser-admin / 0 | 5 / 3600 | 202 | 3.956193 / 4.495056 | 5.098770 | 401 | disabled; 0/2; 0/0 | account_disabled#1; 200 | `fixed-browser-admin.log` |
| fixed-browser-self / 0 | 5 / 3600 | 202 | 4.585125 / 5.129887 | 5.230622 | 401 | disabled; 0/3; 0/0 | account_disabled#2; 200 | `fixed-browser-self.log` |
| fixed-browser-self-fault / 0 | 5 / 3600 | 500 | 11.565723 / — | — | 200 | active; 3/0; 1/1 | none for test subject; 200 | `fixed-browser-self-fault.log` |
| fixed-browser-recovery / 0 | 5 / 3600 | 201 | 4.656454 / 5.225672 | 5.338617 | 401 | active; 0/3; 1/0 | account_recovered#4; 200 | `fixed-browser-recovery.log` |
| fixed-browser-refresh / 0 | 5 / 3600 | 200 | 4.510014 / 5.045932 | 5.085197 | 401 | active; 2/1; 1/1 | session_superseded#5; 200 | `fixed-browser-refresh.log` |
| fixed-browser-logout / 0 | 5 / 3600 | 204 | 12.015835 / — | — | 200 | active; 2/1; 1/1 | logout#6; 200 | `fixed-browser-logout.log` |
| fixed-browser-external-revoke / 0 | 5 / 3600 | 401 | 11.783149 / — | — | 200 | active; 2/0; 1/1 | none for test subject; 200 | `fixed-browser-external-revoke.log` |
| fixed-browser-expiry / 0 | 5 / 3600 | None | 6.393632 / 6.937600 | 6.937602 | 200,401 | active; 0/0; 1/1 | none for test subject; 200 | `fixed-browser-expiry.log` |
| fixed-browser-lock / 0 | 5 / 3600 | 401 | 11.930253 / — | — | 200 | active; 3/0; 1/1 | none for test subject; 200 | `fixed-browser-lock.log` |
| fixed-browser-admin-repeat / 0 | 5 / 3600 | 202 | 4.100854 / 4.648178 | 5.264463 | 401 | disabled; 0/2; 0/0 | account_disabled#7; 200 | `fixed-browser-admin-repeat.log` |
| fixed-P1000-admin-disable / 0 | 1 / 3600 | 202 | 0.192464 / 0.883972 | 1.569576 | 401 | disabled; 0/2; 0/0 | account_disabled#8; 200 | `fixed-P1000-admin-disable.log` |
| fixed-P1000-self-disable / 0 | 1 / 3600 | 202 | 0.732080 / 1.282095 | 1.449071 | 401 | disabled; 0/3; 0/0 | account_disabled#9; 200 | `fixed-P1000-self-disable.log` |
| fixed-P5000-A1000-admin / 0 | 5 / 1 | 202 | — / 0.286268 | 0.927069 | 401 | disabled; 0/2; 0/0 | account_disabled#10; 200 | `fixed-P5000-A1000-admin.log` |
| final-browser-self / 0 | 5 / 3600 | 202 | 4.597714 / 5.136573 | 5.253134 | 401 | disabled; 0/3; 0/0 | account_disabled#11; 200 | `final-browser-self.log` |
| final-browser-admin / 0 | 5 / 3600 | 202 | 3.953211 / 4.503480 | 5.118999 | 401 | disabled; 0/2; 0/0 | account_disabled#12; 200 | `final-browser-admin.log` |
| fixed-browser-admin-credential / 0 | 5 / 3600 | 202 | 11.499954 / — | — | 200 | active; 2/0; 1/1 | credential_revoked#13; 200 | `fixed-browser-admin-credential.log` |

Base self-disable with injected event failure returned 500 but left the user disabled, sessions revoked, feed event absent, and cached API 200 versus uncached 401 through 29.753870 seconds (censored 30-second observation). Candidate injected failure returned 500, rolled back account/session/browser/refresh changes and produced no false event; both APIs remained 200. Successful admin/self disable return 202 with account_disabled; recovery returns 201 with account_recovered; refresh returns 200 with session_superseded. Native first-party logout is 204; attempting to revoke the external API token is 401. Admin credential revocation is 202 and credential reuse is 401. Five bad OPAQUE finishes are 401 (with an honored intermediate rate-limit 429); existing API token remains valid.

At P=5, A=3600 the sequential candidate warmups each measured 100 calls, 99 cache hits and one introspection. P=1, A=3600 did likewise; P=5, A=1 measured 95 hits and five introspections. These are hit ratios for the recorded warmup, not a validated 14:1 workload-wide cost ratio.

### Withheld/withdrawn observations

Earlier browser runs hit stale DOM elements, RP challenge-to-500 conversion, or the real per-minute login limiter. They remain logged and are not security verdicts. `baseline-browser-admin-r3` returned a misleading native 0: sequence rollback holes caused repeated cache flushes, so the cached token was rejected despite no admin event. This false GREEN is explicitly withdrawn; mandatory event assertions and a fresh owned base cache fixed the harness. The corrected long admin run does not rely on this false result. Initial Rust test compilation and a directory-form Node invocation failed before assertions; they are not falsification evidence. Initial HA config exited 1 for the missing identity alias. An initial raw Docker projection check exited 1 solely because mount-array order differed; every mount property matched when compared by destination. Inspection reads of nonexistent guessed filenames exited nonzero and prove no project defect.

### Tested source/image identities

Final production-file manifest SHA-256: `450afba219a91c5d3c36a6301d3a481a92748e1badf9e52cf4affe336339d997`. This hashes compact sorted JSON containing `base` and the following path/hash map; it is an evidence hash, not a release signature.

| Path | SHA-256 |
| --- | --- |
| `crates/broauth-server/.sqlx/query-81b6e8f0816efb6784e1f4f9bca40ed4cf0040ad833345be0d387768e818f7d9.json` | `6f4f24f7b7c3a62e02ba4c76d52d568f63f3bc09760e06b50cfdcdac42950405` |
| `crates/broauth-server/.sqlx/query-8af720ef96235e01f633c5e99010c3736984d63bf429c6a2a4375b5f3e8f9644.json` | `62b258eba0c884d6e20ac221bb89a4c2462bd61e070ec0013bf8b0706e556e70` |
| `crates/broauth-server/migrations/0028_revocation_publication_order.sql` | `5fb5cb0001c2aa7530ac8318cdf3dbfba03f0bfdab1316eb39cc60c49687b03a` |
| `crates/broauth-server/src/repository/sessions.rs` | `308452c16853516358121d65b5fff99cac046e30aeede625be3d5f984947e5d3` |
| `crates/broauth-server/src/routes/admin.rs` | `627315b6916889f1d4a3f49d7c93262ce9e928637a1260d704418c327f6746dd` |
| `crates/broauth-server/src/routes/session.rs` | `5013bca1b2ecf5b3cf30fd128a7cf5d10ab277ebf23b132b1e9a633338e630ad` |
| `examples/protected-api/dpop-verifier.mjs` | `25d800a31fd07b74cd985ec0b2b3019c9a738eaee652156a8fb4978387a34e30` |
| `examples/protected-api/server.mjs` | `f6961cb5dd0cd82df8116dc5e01def669972b69b95b2a571cc5ac804842a950b` |
| `examples/protected-api/verify_dpop.py` | `9d84a4cc9cb3dd16ddfef456a2541f2d0b887dd88b907131126f0bdc22f23d89` |

Final local candidate image: `sha256:31774bee4cf813eb1253b6631a1481e25d12e636d79f3e4f2a4397b5c4a52df6`. Native build exit 0, `final-image-build.log`; the final admin/self browser reruns used its recreated coordinator. Older candidate observations used image `sha256:f3a969fe61d8a00eabce6afc8fbb6f3c6decb53326d66835ea162ab7c44a3e9a`, before comment-only clarifications. Both are local fixture images, never published/signed releases. The inherited revision label names the base; exact candidate provenance uses the file manifest and image ID, not that base label alone.

Local main ref was then `b87023d6b0b75444dd4cdd411dfd1a71285c6487`; cached origin/main and the safe canonical checkout were `11dab01a999a0e8746de3b96702a3f963adf1ebe` **at the time of this audit**. Origin/main later advanced to `3277c42c03d688521b6f0e0fd661ce5790fbef03` (merge of PR #9) and has advanced again since, so treat every SHA in this document as the historical basis it was, never as the current tip; determine the current tip from the live remote. The task selected the specified immutable commit, not the stale local main ref. No ref/main was advanced and no remote state was assumed.

### Completed long baseline observation

Native command exit **1**, expected RED for the missing event:
`python3 scripts/revocation-browser.py --fixture /tmp/broauth-revocation-z0wxu0t7 --case admin-disable --observe-seconds 3700`.
Admin UI returned **202**; DB account was disabled, both session rows revoked,
and no event existed for the disabled subject. Feed HTTP was **200** and
contained only unrelated subjects. Across **6,205 HTTP samples**, the first
6,204 showed cached **200** / uncached **401**; the final sample showed **401**
in both modes. Cached last acceptance: **3,593.545798 seconds**; first
rejection: **3,594.268335 seconds** after mutation observation. This ended
near the token's expiry/age backstop, not from an admin invalidation event.
The recorded API expiry was `2026-09-28T19:39:00.793214+00:00`.
This old harness revision did not record browser/refresh counts or mutation
start; those table cells are **UNRECORDED**, not reconstructed guesses.

The complete native log was programmatically read and every JSON/HTTP sample
validated, including the terminal result. SHA-256 of the full log:
`f5bdb9090aacc62420e2463cbccd10555933ca49079fd0000ff7552c7d9d8cbe`.
`baseline-admin-complete-review.json` contains the review, full native command,
original exit, matching DB/feed observation and terminal verdict. Tool display
truncation of the repetitive log was not used to infer a verdict.

### Preservation and boundaries

Before/after inspection of all **29 pre-task containers** matched ID, name,
image, status, start time, restart count and every mount property. One raw
comparison failed because Docker returned two mount objects in another order;
comparison keyed by mount destination proved the properties were identical.
`preservation-check.json` records this distinction. The canonical checkout
remained on its original SHA/tree with the same untracked `docs/spec/` and
`scripts/spec/`. The old dirty checkout was not opened for modification or
tests. No unrelated container, volume, credentials or Git branch was changed.

The only commits authorized here are local commits on the task's new branch.
The browser script, regression tests, new migration and repair are reviewable
together. Full logs/private fixtures remain outside Git. No workflow, HA
overlay, metadata limiter or preserved runtime configuration was edited.
The first evidence-rendering attempt encountered missing fields from the old
harness record schema; they are explicitly UNRECORDED in the final table.

After testing, only the four verified task-owned Node API processes and the
two exact task Compose projects were stopped (native exits 0). Containers,
volumes, images, generated credentials and full evidence were retained. The
browser examples above require restarting these fixtures, updating their API
PID metadata and bootstrapping a fresh admin: the credential-revocation case
deliberately revoked each fixture's admin credential. The preserved-runtime
comparison was repeated after shutdown. Named and image-created anonymous
volumes, plus the task-local read-only registry bind mounts, were verified
disjoint from all pre-task containers before stopping anything. The initial
shutdown preflight exited 1 because its overly narrow mount check expected
only named volumes; it performed no mutation. Direct inspection established
the actual mount set before the successful preflight. No volume was removed.

An earlier staged whitespace check exited 2 for a trailing blank line in the
generated report. The completed report was restaged and both final whitespace
checks must exit 0 before the local commit. This is a report-formatting gate,
not a test or runtime defect.

### Stop condition

Review this local patch and its stated limitations before granting clearance
for further work. Billing, remote CI and production worst-case lag remain
UNKNOWN. Restored-feed generations, recovery browser grants and concurrent
issuance/re-enable need separate evidence/decisions. No universal “revoked
within five seconds” or production-readiness assertion follows from this task.
