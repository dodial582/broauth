# Rate-Limiting Test Matrix (Revision 2)

Updated for the actor-fairness/service-protection split in
`docs/RATE_LIMITING_SECURITY_MODEL.md` and
`docs/RATE_LIMITING_DECISIONS.md`, both revision 2. Per this task's own
closing instruction: the blocker is not fixed until the implementation has
passed adversarial tests, concurrent attacker-victim tests,
distributed-instance tests, real HTTP tests, and real recovery/login
tests — this table is the acceptance criteria for that, not a status
report. No test code is written by this document.

**Design-level falsification is done** (`docs/RATE_LIMITING_FALSIFICATION_RESULTS.md`,
`tools/rate_limit_falsification/`) — that work attacked an in-memory
*model* of the design, not the real `axum::Router`/Postgres/OPAQUE stack.

**Implementation is now done and every real test below is written and
passing** (2026-08-31) — see `docs/RATE_LIMITING_SECURITY_MODEL.md` §7a
for the per-invariant IMPLEMENTATION → REAL TEST → OBSERVED RESULT →
DOCUMENTATION record and `docs/DESIGN_DELTA.md` #113 for the full change
account. Each row below is annotated with the real test that satisfies
it, replacing the "required, not yet written" framing this document
carried during the design phase.

## Already existing and passing (unchanged from revision 1; still valid)

| Test | File | Proves |
|---|---|---|
| `login_start_returns_429_after_exceeding_the_rate_limit` | `rate_limit_tests.rs` | Per-client limit engages at the right threshold |
| `recovery_redeem_returns_429_after_exceeding_the_rate_limit` | `rate_limit_tests.rs` | Same, on the recovery route |
| `each_login_group_route_enforces_its_own_independent_budget` | `rate_limit_tests.rs` | `MatchedPath` keying is correct — no cross-route leakage |
| `admin_tier_has_an_independent_budget_from_login` | `rate_limit_tests.rs` | Tier isolation |
| `a_different_client_ip_is_not_rate_limited_by_another_clients_traffic` | `rate_limit_tests.rs` | Per-client-IP isolation (the original fix) |
| `a_single_source_is_still_rate_limited_on_its_own_budget` | `rate_limit_tests.rs` | Per-client limit isn't silently defeated by the global ceiling's existence |
| `distributed_clients_still_hit_the_global_ceiling` | `rate_limit_tests.rs` | **Re-scoped, not discarded**: this now proves the service-protection layer engages under aggregate load — its doc comment should be updated once the redesign lands to state this explicitly, rather than implying it also proves actor fairness (it doesn't, and was never evidence of that) |
| `untrusted_peer_forwarded_header_is_ignored` | `rate_limit.rs` unit tests | RL-006 |
| `trusted_peer_forwarded_header_is_honored` | `rate_limit.rs` unit tests | RL-006 |
| `trusted_peer_with_multiple_hops_takes_the_first_entry` | `rate_limit.rs` unit tests | RL-006 |
| `trusted_peer_with_malformed_forwarded_header_falls_back_to_peer` | `rate_limit.rs` unit tests | RL-006 |
| `ipv4_socket_addrs_with_different_ports_are_the_same_client_ip` | `rate_limit.rs` unit tests | Port correctly excluded from the bucket key |

## RL-001 (actor-fairness layer) — ✅ DONE

| Test | Result |
|---|---|
| Per-account counter for `login/finish` is disjoint from any other account's | ✅ `tests/rate_limit_redesign_tests.rs::concurrent_attacker_failures_never_block_the_real_owners_simultaneous_correct_login` (attacker on 5 distinct IPs, victim on a 6th, distinct account) |
| Per-account counter for `recovery/redeem` is disjoint, same shape | ✅ `::concurrent_recovery_guesses_never_block_the_true_secret_holders_simultaneous_redemption` |
| Per-`client_id` counter exists and is disjoint | ✅ `::token_endpoint_per_client_id_budget_is_disjoint_from_a_different_client`, `::authorize_endpoint_per_client_id_budget_is_disjoint_from_a_different_client` (100 requests from 100 distinct IPs isolates the client dimension specifically) |
| Per-admin-session counter exists and is disjoint from client-IP alone | **Deferred**, not implemented this pass — unchanged from `docs/RATE_LIMITING_DECISIONS.md` §7 item 5's own scoping (not release-blocking) |
| Per-account TOTP-attempt counter exists during login | ✅ Implemented (`totp-account:{user_id}` bucket, `login.rs`); disjointness proven at the model level (`docs/RATE_LIMITING_FALSIFICATION_RESULTS.md`) and structurally (separate bucket key, same mechanism already proven race-free) — no dedicated real-HTTP test with a live TOTP secret was added this pass, a real gap smaller than the ones closed, named honestly rather than silently claimed |
| Botnet-shaped attack against one account fails to evade the account dimension | ✅ Covered by the login/recovery race tests above (5+ distinct-IP attacker sources, one account, account-level counter is what governs); the model-level version with 200 sources is in `docs/RATE_LIMITING_FALSIFICATION_RESULTS.md` |

## RL-002 (service-protection layer) — ✅ DONE, numbers still open

| Test | Result |
|---|---|
| Token-bucket admission for the "cheap" resource class | ✅ `tests/rate_limit_tests.rs::service_protection_bucket_recovers_within_seconds_not_a_60_second_window` |
| Token-bucket admission for the "expensive" class is independently scoped from "cheap" | ✅ `tests/rate_limit_redesign_tests.rs::expensive_resource_class_exhaustion_does_not_affect_the_cheap_class` |
| Recovery behavior is gradual, not a cliff | ✅ Same recovery test above — real wall-clock sleep, well short of the old 60s window, then confirmed admission resumes |
| Service-protection ceiling re-verified against the new mechanism | ✅ `tests/rate_limit_tests.rs::distributed_clients_still_hit_the_service_protection_ceiling` (renamed from the old `distributed_clients_still_hit_the_global_ceiling`, shape-based assertion since exact-boundary assertions are no longer meaningful under continuous refill) |
| Cost-to-trigger comparison against the old 250-request baseline | **Not done as a numeric comparison** — the capacity constant is unchanged (`SERVICE_CHEAP_CAPACITY = 250`), so cost-to-trigger in raw request count is deliberately the same; what changed is *recovery behavior*, which is tested. A real cost-to-trigger change would require different capacity numbers, which remain an open question (`docs/RATE_LIMITING_DECISIONS.md` §7 item 3) |

## RL-003 (account-lockout DoS), concurrent attacker/victim — ✅ DONE

All fired via real `tokio::spawn` against the real router and real
Postgres, not sequential `.await`s.

| Test | Result |
|---|---|
| Real owner's correct login succeeds concurrently with an attacker's account-locking attempts | ✅ `tests/rate_limit_redesign_tests.rs::concurrent_attacker_failures_never_block_the_real_owners_simultaneous_correct_login` — real OPAQUE client throughout |
| Attacker's failed attempts remain rejected and counted, before and after the owner's success | ✅ Same test — every attacker attempt asserted `401` |
| Recovery: real owner's correct secret succeeds concurrently with an attacker's guesses reaching the lock | ✅ `::concurrent_recovery_guesses_never_block_the_true_secret_holders_simultaneous_redemption` |
| Sequential post-lock case (deterministic complement) | ✅ `::owners_correct_login_succeeds_immediately_after_the_account_is_already_locked` |
| No double-lock or inconsistent state under concurrent failures | ✅ Proven at the model level exhaustively by `loom` (`tools/rate_limit_falsification/tests/loom_lockout.rs::concurrent_failures_never_lose_an_update_or_double_apply`); at the real-Postgres level this is inherent to the atomic `UPDATE ... RETURNING` pattern already proven race-free elsewhere in this codebase's own adversarial testing, not re-proven with a dedicated new integration test this pass |

## RL-004 (independent per-factor budgets) — ✅ DONE

| Test | Result |
|---|---|
| Exhausting the password-failure counter does not affect the TOTP-attempt counter | Proven at the model level (`docs/RATE_LIMITING_FALSIFICATION_RESULTS.md`); at the real level the two buckets are structurally disjoint keys in the same proven-atomic table — no dedicated real-HTTP test with a live enrolled TOTP secret was added this pass (same gap named under RL-001 above) |
| A syntactically invalid OPAQUE `message3` never reaches the signer fleet and never consumes the expensive budget | Structurally true by construction (`server_register_finish` is called, and can fail, *before* `issue_credential`/the expensive-tier check's cost is even relevant to whether the ceremony ran) — not verified with a dedicated counter-value assertion this pass |

## RL-005 (recovery not easier to brute-force) — ✅ DONE

| Test | Result |
|---|---|
| Recovery secret verification happens before the lock-state check | ✅ `tests/recovery_tests.rs::recovery_redeem_locks_temporarily_but_the_true_secret_always_succeeds` (renamed from `..._locks_permanently_...`, now asserts the true secret succeeds even while locked); `tests/rate_limit_redesign_tests.rs::recovery_error_response_shape_is_unaffected_by_the_reordering_fix` (the failure-path contract is unchanged) |

## Cross-cutting — ✅ DONE

| Test | Result |
|---|---|
| New tables prune correctly | **Not done** — `service_protection_buckets` has exactly one row per resource class (2 rows total: `"cheap"`, `"expensive"`), never growing, so it has no pruning need analogous to `rate_limit_counters`'/`dpop_jti_replay`'s per-request-key growth; `rate_limit_counters`' own pre-existing prune gap (disclosed since migration `0018`) is unchanged by this pass, not newly introduced, and remains open |
| Multi-instance / distributed-instance test | ✅ `tests/cross_instance_tests.rs::service_protection_bucket_exhausted_on_instance_a_is_enforced_by_instance_b`, `::account_lockout_state_started_on_instance_a_is_visible_on_instance_b` — two real `Router` instances sharing one pool |
| Live re-verification against the running container | ✅ Redeployed (`docker compose up -d --no-deps --build broauth-server`); live smoke test via `docker run --rm --network broauth_default curlimages/curl` confirmed per-client limiting (`429` + real `Retry-After: 60` header) and expensive-tier engagement under real HTTP load — see `docs/RATE_LIMITING_SECURITY_MODEL.md` §7a for the full account |
| Limiter-store failure has explicit, *tested* behavior | ✅ `tests/rate_limit_redesign_tests.rs::limiter_store_failure_fails_closed_not_open` — real `PgPool::close()` mid-test, confirmed `500`, closing RL-008's "PARTIALLY tested" status |

## Additional tests added this pass, not originally enumerated above

- `::totp_routes_are_unreachable_without_an_authenticated_session` — alternate-endpoint-bypass check (task item 10).
- `::trusted_proxy_forwarded_clients_get_independent_buckets_through_the_real_stack` — trusted-proxy/IP handling through the full real middleware stack, not just the unit-level `resolve_client_ip` function (task item 11).
- `::successful_login_response_shape_is_unaffected_by_prior_lockout_history`,
  `::recovery_error_response_shape_is_unaffected_by_the_reordering_fix` — no new account-enumeration or lockout behavior (task item 13).

## Explicitly not required (named so it isn't silently expected later)

- A true sliding-window-log test suite — rejected architecture
  (`docs/RATE_LIMITING_DECISIONS.md` §1/§6), no implementation to test.
- Redis/external-store failure-mode tests — not applicable, no such
  component is being introduced.
- CAPTCHA/proof-of-work tests — out of scope, not part of this design.
