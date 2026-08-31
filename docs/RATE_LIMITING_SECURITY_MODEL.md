# Rate-Limiting Security Model (Revision 2)

**Supersedes the framing in this document's own first revision.** That
revision proposed "check the per-client bucket before the global bucket"
as a fix for cross-actor exhaustion. On review, that claim does not hold:
reordering the checks does not change which requests increment the global
counter, so a botnet of individually-compliant actors — each staying
under its own per-client limit — still drives the shared global counter
past its ceiling and still causes 429s for every other actor that
minute. The bug was never in the check order; it was in treating **actor
fairness** and **service protection** as one control. They are addressed
separately throughout this revision. Revision 1's "/64 identifies a user"
and "correct proof should always bypass lock" claims were also asserted,
not proven — both are proven or disproven explicitly in §5–§6 below.

Evidence tags: **FACT** (verified by reading current source or existing
tests) / **EXTERNAL** (RFC or established security literature) /
**INFERENCE** (reasoned from FACTs) / **UNKNOWN** (not determinable
without more work, e.g. real production traffic data).

## 1. The two goals, stated precisely, and why they are not one control

**Actor fairness**: for any two distinct actors X and Y, X's traffic must
never cause Y's compliant request to be rejected. This is a per-identity
property — it can only be true if X and Y's admission decisions are
computed from counters that are *disjoint by construction* (X's requests
never increment anything Y's decision reads).

**Service protection**: the deployment has finite real capacity (database
connections, CPU for OPAQUE/OPRF evaluation, network and CPU on the three
separate FROST signer processes). Past that capacity, the service must
shed load to survive, and by definition this means *some* compliant
request gets rejected because of *other* traffic — that is what a capacity
ceiling is for.

**These cannot be unified into one mechanism.** Any single shared counter
that decides admission is, by construction, a service-protection
mechanism only — it cannot simultaneously guarantee actor fairness,
because guaranteeing fairness requires the decision to depend *only* on
the requesting actor's own history, and a shared counter's value depends
on everyone's. Revision 1's global bucket was asked to do both jobs and
can mathematically only do one. This revision keeps both mechanisms, gives
each an invariant it is actually responsible for (RL-001 for fairness,
RL-002 for protection), and stops asking the service-protection layer to
prove a fairness property it structurally cannot prove.

## 2. Actor-identity dimensions re-examined

| Dimension | Exists today? | Is it a *reliable actor identity*, or a heuristic? |
|---|---|---|
| IP/source (v4) | Yes, per-client bucket | Heuristic. A stable proxy for "one real-world sender" only for a range of common cases (a home connection, a single server); defeated by any actual botnet, and over-broad for CGNAT/office NAT (§4). Never treat as identity — treat as a rate-shaping signal that raises attacker cost. |
| IPv6 prefix | No prefix-awareness exists (full 128-bit address is the key today) | **Not an identity at any prefix width, proven in §4** — neither an upper bound (large cloud/ISP allocations exceed any prefix a server picks) nor a lower bound (legitimately shared prefixes exist) |
| Account/subject | Only as a binary lockout (login, recovery); no graduated counter | The one dimension an attacker cannot multiply for free when the goal is *targeting a specific account* — attacking account A can never be made to also look like traffic against account B, because the identifier is chosen by the attacker's own request, not assignable at will the way a source address is |
| OAuth client (`client_id`) | Not bucketed at all — `default` tier's global bucket is shared across every registered RP | Reliable identity for endpoints that require it (`/v1/oidc/token`, `/v1/oidc/authorize`) — `client_id` is authenticated (or at least attributable) per request, unlike an IP |
| Tenant | N/A | Not applicable — single-tenant-per-deployment by design (`[[project_broauth]]` memory); the deployment-wide service ceiling already plays this role |
| Endpoint/operation | Yes — `MatchedPath` keying, proven correct by existing tests | Reliable — routing itself is authoritative |
| Authenticated session | Exists as a precondition (DPoP-bound `AuthenticatedSession`) for `totp/*`, `recovery/register`, and admin routes, but is **not itself a rate-limit dimension** — `admin_tier` still keys only on client IP, not on which admin credential is acting | Would be a reliable identity (a session is cryptographically bound to one DPoP key) if used — currently unused for this purpose |
| Global service capacity | Yes (the `*_RATE_LIMIT_GLOBAL` constants) | Not an identity at all, and not meant to be one — this is exactly the service-protection layer, scoped correctly only when it stops trying to also serve as an actor-fairness signal |

## 3. Why "/64 identifies a user" is false (disproving a named assumption)

**FACT (EXTERNAL)**: RFC 6177 recommends ISPs delegate at minimum a `/64`
to an end site, but commonly delegates `/56` or `/48` — meaning a single
real-world customer routinely controls many `/64`s, not one. A `/64`
boundary therefore **under-buckets** a moderately resourced attacker: they
can rotate across 2^(64-N) distinct `/64`s from a single `/N` allocation
(e.g., 256 distinct `/64`s from one `/56`) for the cost of choosing a
different source address on hardware they already control — no additional
acquisition cost at all, the same zero-cost rotation the per-address
bucket already fails to stop, merely raised by a constant factor, not
eliminated.

**FACT (EXTERNAL)**: conversely, some carrier-grade NAT66 and shared
hosting configurations legitimately place many unrelated end users behind
one `/64` or wider — a `/64` bucket **over-buckets** in these cases,
creating exactly the false-positive/false-lockout risk this task's
instructions named explicitly as something to prove, not assume.

**Conclusion**: no IP prefix width is an actor-identity guarantee — it is
a heuristic that changes an attacker's rotation cost by a constant factor
while never approaching zero, and simultaneously risks legitimate
collateral bucketing at any width chosen. It belongs at the
service-protection layer (raising the cost of triggering the global
ceiling cheaply) or as a supplementary signal under the account dimension
— never as the sole or primary mechanism relied upon to prove RL-001 for
account-targeted or credential-stuffing threats. This reverses revision
1's treatment of IPv6 prefixing as a fix for RL-001; it is now scoped
correctly under §7 as a service-protection-layer input only.

## 4. Threat-by-threat analysis

**NAT/shared IPs** — FACT: legitimate users behind one NAT share a
per-client bucket. A real cost of using IP as any part of the design, in
either direction (§3). Not solvable by IP-shape tuning; solvable only by
not relying on IP for fairness where a stronger identity (account,
client) is available.

**IPv6 rotation** — FACT, proven in §3: zero-cost at any prefix width the
server can practically choose. The per-client dimension cannot be the
actor-fairness guarantee against this on its own; account/client
dimensions must carry that weight for authentication endpoints.

**Botnets** — FACT/INFERENCE: a botnet is, from this system's point of
view, indistinguishable from "many distinct legitimate IPs," by
definition — it is the IPv4 analogue of IPv6 rotation, at a real but
nonzero acquisition cost to the attacker (control of many hosts, or an
open-proxy/residential-proxy list). The existing per-client bucket already
resists a single-source attacker; it provides no resistance to this class,
by construction — this is precisely the case the service-protection layer
exists for (RL-002), not the actor-fairness layer.

**Distributed attacks (general)** — FACT, proven by this codebase's own
test `distributed_clients_still_hit_the_global_ceiling`
(`rate_limit_tests.rs`): 250 distinct, individually-compliant IPs collapse
the shared global bucket for `register/start`. Read from any one of those
250 actors' own perspective, each was compliant; read from an unrelated
251st actor's perspective, they were denied by traffic they had no part
in. This is not evidence the global ceiling is broken — it is evidence
that a *service-protection* control did its job (shed load once
aggregate demand crossed a threshold). Whether that threshold is *cheap
enough to reach that it constitutes a practical DoS* is a separate,
real question — that is exactly RL-002, and the honest answer today is
yes: 250 requests, each within its own 5/60s budget, is a trivially
affordable cost for a botnet or a single IPv6 `/56`.

**Account-targeted lockout** — FACT (unchanged from revision 1, restated
precisely): `login/finish`'s failure path locks a named account for 900s
after 5 unauthenticated wrong-password requests; `recovery/redeem`'s
failure path **permanently** locks after 5 wrong-secret requests, with no
expiry and no path back that doesn't itself require the account access
being denied. See §5 for the formal state machine and the proof of what
does and doesn't fix this without weakening brute-force resistance.

**Credential stuffing** — FACT: the account-level failure counter is
IP-independent, so distributed credential stuffing against *one* target
(many IPs, one account, each trying a different candidate password) is
already structurally bounded by the same 5-attempt counter that causes the
lockout-DoS above. §5's state-machine analysis resolves this tension
directly rather than picking a side and ignoring the other, as instructed.

**Recovery-secret guessing** — FACT: the secret is a fresh 256-bit value
from `OsRng` (`recovery.rs:19-23`), never derived from anything
guessable. **EXTERNAL**: the probability of guessing a uniformly random
256-bit value within 5 attempts is on the order of 5 × 2^-256 —
computationally zero under any realistic model. Brute force of the secret
itself is not a real threat *regardless* of the lockout policy; the
lockout's only real job here is to bound the *number of failed database
round trips* an attacker can force, not to prevent a lucky guess. This
materially changes the calculus in §5/§6 for what "correct secret bypasses
lock" actually costs in residual risk (essentially nothing, since a
non-owner presenting a correct match is not a realistic event).

**MFA guessing** — **new finding this revision**: FACT, confirmed by
reading `login.rs:199-216` — a wrong TOTP code during login returns
`TotpInvalid` with **no counter increment anywhere**. The *only* attempt
limit bounding TOTP guessing is the outer login-tier per-IP budget
(5/60s), the same budget that bounds everything else on that route.
Two mitigating facts, both confirmed by reading the code: (1) the TOTP
branch is only reached *after* `server_login_finish` has already
cryptographically verified the password (`login.rs:157-172` gates entry),
so an attacker who does not know the password can never reach the TOTP
guess at all; (2) **EXTERNAL**: a 6-digit TOTP code is a 1-in-1,000,000
space, narrowed further in the attacker's favor only by the standard
±1-step tolerance window (RFC 6238), i.e. roughly 1-in-333,000 effective
per attempt. Given fact (1), MFA guessing is only a real concern for an
attacker who *already possesses the correct password* (credential
stuffing) and is now trying to also clear the second factor — and for
that attacker, no independent per-account budget exists at all today
(only the shared per-IP/global structure), unlike the password dimension,
which does have one. This is exactly the gap RL-004 (independent budgets
per factor) names.

**Legitimate traffic spikes** — INFERENCE, unchanged from revision 1: the
`*_RATE_LIMIT_GLOBAL` constants are an explicitly disclosed placeholder,
not measured against real traffic. Still UNKNOWN whether today's numbers
are generous or tight for genuine peak legitimate load.

**Multiple application replicas** — FACT, unchanged: sound. Shared
Postgres table + SQL-computed `window_start` gives every replica the same
window for the same real moment with no direct coordination.

**Limiter-store failure** — FACT, unchanged: fails closed (every
rate-limited route returns `500` until the database recovers), sharing its
entire failure domain with the primary application database. Explicit and
safe from a bypass standpoint; a real availability trade-off, named in
RL-008 as requiring the project owner's affirmative confirmation, not
silently accepted as free.

**Clock skew** — FACT, unchanged: not a gap — `window_start` is computed
from the database's own `now()`.

**Race conditions** — FACT: the counter increments themselves are
provably atomic (`INSERT ... ON CONFLICT DO UPDATE`, `UPDATE ... SET x =
x + 1 RETURNING`), the same pattern independently proven race-free
elsewhere in this codebase's own adversarial testing. The *sequencing*
around them is not always one transaction — `login_finish_attempt`
calls `increment_failed_login_attempts` and `set_locked_until` as two
separate statements (`login.rs:164-167`). Confirmed this is **not** a
lost-update race (Postgres's row lock on the `UPDATE ... RETURNING`
serializes concurrent incrementers, so no two concurrent failures can
read the same post-increment count), only benign redundant-write churn if
two concurrent failures both cross the threshold — not a security
finding, named for completeness since race conditions were explicitly
requested for analysis.

**Retry storms** — FACT, unchanged from revision 1: both counters
increment on every `enforce()` call regardless of outcome, and no
`Retry-After` header exists, so an already-rejected client's retries
continue to spend shared global budget for no benefit to itself. This
remains real, but — per §1 — reordering which counter is checked first
does not change *whether* the global counter is incremented by a
compliant-but-already-over-its-own-limit client; it only stops a client
that has *exceeded its own limit* from continuing to spend global budget.
It does nothing for RL-001 against a botnet where every single request is
individually within its own per-client budget (the actual proven attack in
`distributed_clients_still_hit_the_global_ceiling`). Retained as a
service-protection-layer hygiene improvement, not reclassified as an
RL-001 fix.

**Proxy spoofing** — FACT, unchanged, sound: `resolve_client_ip` only
honors `X-Forwarded-For` from a configured trusted-proxy peer, proven by
four existing unit tests.

## 5. Login/recovery lockout: formal state machine and concurrent
   attacker/victim race proof

**States**, per account: `Open(fails=0)`, `Degraded(fails=n)` for
`0 < n < MAX`, `Locked(fails≥MAX, until=T)`.

**Events**: `Attempt(actor, proof)`, where `proof ∈ {Valid, Invalid}`.
`Valid` means the request's OPAQUE finish message (login) or the
presented secret (recovery, via `ct_eq`) cryptographically checks out
against the stored record — a fact only the database itself can produce,
never self-asserted by the caller.

**Load-bearing security fact (FACT, not assumed)**: OPAQUE's own design
guarantee — and this codebase's use of `server_login_finish`'s real
result as "the *only* authority for whether authentication succeeded"
(`login.rs:99-101`'s own comment, verified against the actual match
arms) — means an actor without knowledge of the account's real password
can *never* cause `proof = Valid` to occur for that account. The same
holds for recovery: `ct_eq` against a 256-bit secret the attacker cannot
feasibly guess (§4). **This is the entire basis for what follows** — it
is what makes "valid proof" a trustworthy signal of legitimate ownership,
not merely a client-side claim.

**Concurrent race, worked through explicitly** (as instructed): attacker
sends `Attempt(attacker, Invalid)` #5 (crossing the lock threshold) at
approximately the same wall-clock moment the true owner sends
`Attempt(owner, Valid)`, both against account A.

- The two requests are independent HTTP requests, independent database
  round trips; Postgres serializes the two `UPDATE`/`INSERT` statements
  that touch account A's row (row-level locking — the same guarantee
  already proven elsewhere in this codebase for `authorization_codes` and
  DPoP-jti single-use enforcement), so there is no lost-update on the
  counter itself regardless of arrival order.
- What differs between the three policies below is **what the owner's
  request does with a stale or freshly-locked read of `locked_until`**,
  and that is a design choice, not a database race — the database
  guarantees serialized writes; it says nothing about which policy a
  handler should apply once it has proof in hand.

**Policy A — proof-priority (a success is never blocked by lock state)**:
the lock is checked and enforced only on the `Invalid` branch (as it must
be, to keep counting and eventually locking); the `Valid` branch never
reads or is gated by `locked_until` at all, and unconditionally resets
`fails=0`. Given the load-bearing fact above, `Valid` is reachable *only*
by the true credential holder. Therefore Policy A introduces **no new
capability for an attacker without the credential** — such an attacker
can never reach the branch that bypasses the lock, by the same
cryptographic guarantee that makes the lock meaningful in the first place.
Race-simple: since the success path never conditions on `locked_until`,
there is no TOCTOU window to reason about on that path at all — this is
what "never read the lock on the success branch" buys, structurally, not
by careful timing.

*Residual, named honestly*: a credential-stuffing attacker who already
possesses the account's real password (via breach/reuse elsewhere) is, by
definition, cryptographically indistinguishable from the owner at this
layer, under **every** policy including today's (Policy B) — a system
with no lockout at all has this identical property. Policy B differs only
in that it can *incidentally* delay such an attacker by up to 900s if
unrelated noise (or the attacker's own earlier failed guesses) tripped the
lock first — a minor, one-time speed bump, not a real barrier, purchased
at the cost of imposing that same delay on the real owner whenever
*anyone* trips the lock first. This trade-off is real and is compared
directly against Policy C in `docs/RATE_LIMITING_DECISIONS.md`.

**Policy B — strict lockout (today's actual behavior)**: `Locked` blocks
`Valid` too. FACT, confirmed by direct code reading
(`login.rs:185-188`, `recovery.rs:117-119`) — this is what is deployed
today. Proven vulnerable: any party who knows only the account identifier
imposes a bounded-but-repeatable (login) or **permanent** (recovery)
denial on the true owner, with zero credential knowledge required.

**Policy C — escalating per-account delay, never an outright block**:
sketched and compared in the decisions document; not proven further here
since it is a new mechanism, not an analysis of the existing one.

## 6. Disproving "correct recovery secret should always bypass permanent
   lock" as an unexamined assumption

Examined, not assumed: the residual risk of letting a `Valid` recovery
match always succeed is bounded by the probability a *non-owner* ever
produces `Valid` — shown in §4 to be on the order of 2^-256 per guess,
zero for any practical purpose regardless of how many guesses an attacker
is permitted before the mechanism intervenes. The lockout's real function
against recovery is bounding *server-side work and enumeration signal*
(distinguishing "no such account" from "account exists, wrong secret" via
timing or the `RecoveryLocked` vs `RecoveryInvalid` distinction, §
`RedeemRecoveryResponse`), not bounding brute-force success probability,
which was never meaningfully at risk. This makes the case for
"always honor a valid match, regardless of lock state" *stronger* for
recovery than for login (§5's residual credential-stuffing caveat does
not apply here at all — there is no external breach corpus of 256-bit
random secrets to stuff).

## 7. Security invariants

**Falsification note**: every invariant below marked *corroborated* has
been attacked with real adversarial concurrent simulations (real
multi-threaded tokio tasks, and for RL-003/RL-007 also exhaustive `loom`
interleaving exploration) against an in-memory model of this design, each
paired with a matching legitimate-user coexistence case, per this
project's own falsification pass. See
`docs/RATE_LIMITING_FALSIFICATION_RESULTS.md` and
`tools/rate_limit_falsification/` for the harness, the specific test
names, and the concrete numbers (including a positive control proving the
harness can detect the known live bug, and two bugs found and fixed in
the harness itself before its results were trusted). This is model-level
evidence, not a substitute for the real Postgres/HTTP integration tests
`docs/RATE_LIMITING_TEST_MATRIX.md` still requires.

| ID | Invariant | Status (today's deployed code) | Evidence | Proposed-fix status (simulated) |
|---|---|---|---|---|
| RL-001 | One actor cannot exhaust another actor's authentication budget | **Provable only within the actor-fairness layer** (per-IP, per-account, per-client dimensions, each disjoint by construction) — **not** a property the shared global ceiling can or should be asked to prove, per §1's formal argument. Scoped this way, RL-001 is currently violated wherever a dimension is missing: no per-account budget shapes anything but a binary lock (§5), no per-client (`client_id`) dimension exists at all (§2), and IP alone is proven insufficient (§3–4). | `distributed_clients_still_hit_the_global_ceiling` proves the *service-protection* layer engages; it is not evidence about the actor-fairness layer at all, which has no botnet-resistant dimension for account-targeted or credential-stuffing traffic today | **Corroborated** — real multi-threaded 300-source botnet + 200-source distributed credential stuffing, disjointness held under both; `docs/RATE_LIMITING_FALSIFICATION_RESULTS.md` |
| RL-002 | A global service-protection ceiling cannot be triggered cheaply by unrelated actors in a way that creates indefinite cross-user denial of service | **Violated today.** 250 individually-compliant requests (trivial over IPv6, affordable over IPv4) trigger it, and its effect lasts a full 60-second window per route — not indefinite in the literal sense, but renewable every 60 seconds at the same trivial cost, which is denial-of-service in practical terms. "Cheap to trigger" and "long-lived once triggered" are the two knobs `docs/RATE_LIMITING_DECISIONS.md` addresses. | `distributed_clients_still_hit_the_global_ceiling`, `rate_limit.rs` module doc comment's own admission that the global numbers are an unmeasured placeholder | **Corroborated qualitatively, numbers still open** — simulated recovery latency 1.2s (token bucket) vs 60s (fixed window); real capacity/refill values remain undecided (`docs/RATE_LIMITING_DECISIONS.md` §7) |
| RL-003 | An attacker cannot create account lockout for a victim using only the victim's identifier | **Violated today (Policy B, §5).** Login: 900s, self-expiring. Recovery: permanent, no self-service path. | `login.rs:161-172`, `recovery_secrets.rs:84-97`, both confirmed by direct reading | **Corroborated exhaustively** — `loom` explored every interleaving of concurrent attacker failures vs. the owner's valid attempt, zero rejections, both for login and recovery ordering; 500-trial real-thread Monte Carlo agrees (0/500); positive control confirms the harness detects today's real bug (43–52/500 under Policy B) |
| RL-004 | Password, recovery, and MFA attacks have independent security budgets | **Violated today.** Password has a per-account counter (flawed shape, but present). Recovery has a per-account counter (flawed shape, but present). **MFA/TOTP during login has no per-account counter at all** — new finding this revision, §4 — only the shared per-IP/global structure bounds it, and only reachable post-password-proof, which narrows but does not eliminate the gap for a credential-stuffing attacker. | `login.rs:199-216`, confirmed no `try_claim_step`-adjacent failure counter exists for wrong codes | **Corroborated** — expensive/cheap resource classes and password/TOTP counters both proven independent under real concurrent load, no cross-contamination |
| RL-005 | Recovery cannot become an easier path to brute-force than primary auth | **Holds today, proven not assumed.** Recovery secret entropy (256 bits, `OsRng`) vastly exceeds realistic password entropy (commonly cited as roughly 20–40 bits for human-chosen passwords, EXTERNAL/NIST SP 800-63B-adjacent literature) even combined with a 6-digit TOTP's ~19–20 bits. Recovery is cryptographically the *harder* path to brute-force by a wide margin; its real exposure is the lockout-shape issue already covered under RL-003, not brute-force feasibility. Note recovery does bypass MFA by design (deletes `totp_secrets` on success, matching the documented WhatsApp/Apple-style recovery model) — a deliberate, disclosed trade-off, not a new gap. | `recovery.rs:19-23,117-135,213-215`; entropy comparison above | **Not a concurrency claim** — out of scope for the falsification harness by design, unchanged |
| RL-006 | Trusted-proxy client identity cannot be spoofed | **PASS**, unchanged from revision 1 — `resolve_client_ip`, proven by 4 existing unit tests | `rate_limit.rs:162-173` and its test module | **Not a concurrency claim** — out of scope for the falsification harness, already proven |
| RL-007 | The limiter remains correct under distributed concurrency | **PASS at the counter-arithmetic level** (atomic `INSERT/UPDATE ... RETURNING`, proven pattern). **Does not by itself imply RL-001 or RL-002 hold** — "correct arithmetic" and "correct security outcome" are different claims, kept separate per this revision's own §1 framing, not conflated as revision 1 implicitly did | `repository/rate_limit_counters.rs:24-45`, `users.rs:59-68` | **Corroborated at the state-machine level too** — exhaustive loom proof that concurrent failures never lose an update or double-apply; botnet test confirms no cross-key corruption |
| RL-008 | Limiter-store failure has explicit, tested security behavior | **Explicit, PARTIALLY tested.** Fails closed by construction (`ServerError::Database` → `500`, never `next.run`) — a real, named trade-off (shares its failure domain with the primary DB) requiring the project owner's affirmative sign-off, not a defect to silently fix. "Tested" today only at the code-reading level; no test actually severs the DB mid-request and asserts the 500/fail-closed behavior end-to-end — named as a gap in `docs/RATE_LIMITING_TEST_MATRIX.md` | `rate_limit.rs:254,280,306`, `error.rs:137,235-236` | **Corroborated under concurrency** — 100 concurrent requests racing a mid-flight health-flip, 5 repeated runs, zero torn/fabricated/duplicated admissions in any run |

## 7a. Implementation and integration-verification record (2026-08-31)

The design above is now implemented and integration-tested against the
real Postgres-backed `axum::Router`, real OPAQUE flows, and (redeployed)
the real running container — not just the model-level falsification in
`docs/RATE_LIMITING_FALSIFICATION_RESULTS.md`, which remains design
evidence only. For each invariant: what was built, the real test that
proves it, what was actually observed, and where it's documented.

**RL-001** (actor fairness)
→ IMPLEMENTATION: IPv6 `/64`-prefix bucketing (`ip_bucket_key`,
`rate_limit.rs`); per-`client_id` dimension for `/v1/oidc/token` and
`/v1/oidc/authorize` (`client_dimension_admits`); the pre-existing
per-account counters (below, RL-003/RL-004) cover login/recovery.
→ REAL TEST: `rate_limit.rs`'s own `ipv6_addresses_sharing_a_64_prefix_share_a_bucket_key`/`ipv6_addresses_in_different_64_prefixes_have_different_bucket_keys`;
`tests/rate_limit_redesign_tests.rs::token_endpoint_per_client_id_budget_is_disjoint_from_a_different_client`,
`::authorize_endpoint_per_client_id_budget_is_disjoint_from_a_different_client`
(100 requests from 100 distinct IPs, one `client_id`, isolating the
per-client_id dimension specifically from the per-IP one).
→ OBSERVED RESULT: `cargo test -p broauth-server` — all pass; both
per-client_id tests confirm client-a/client-x's exhaustion (100 requests,
each from a distinct IP) does not affect client-b/client-y.
→ DOCUMENTATION: this section; `docs/DESIGN_DELTA.md` #113.

**RL-002** (service protection)
→ IMPLEMENTATION: `service_protection_buckets` table + `ServiceProtectionRepository::try_consume`
(continuous-refill token bucket, one atomic CTE-based `UPDATE`), split
into `"cheap"`/`"expensive"` resource classes, replacing the old
`"...:global"` fixed-window bucket entirely.
→ REAL TEST: `tests/rate_limit_tests.rs::distributed_clients_still_hit_the_service_protection_ceiling`,
`::service_protection_bucket_recovers_within_seconds_not_a_60_second_window`;
`tests/cross_instance_tests.rs::service_protection_bucket_exhausted_on_instance_a_is_enforced_by_instance_b`.
→ OBSERVED RESULT: aggregate demand well past capacity is rejected
(shape-based assertion, not an exact boundary, since the real mechanism
now refills continuously in real wall-clock time during the test itself);
recovery to a fresh admitted request confirmed within seconds of real
sleep, not a 60-second window; the bucket is confirmed shared across two
independent `Router` instances against one pool. Numeric capacity/refill
values remain placeholders (`SERVICE_CHEAP_CAPACITY`/`SERVICE_EXPENSIVE_CAPACITY`
in `rate_limit.rs`) — still UNKNOWN pending real production load data,
unchanged from every prior revision's own disclosure.
→ DOCUMENTATION: this section; `docs/DESIGN_DELTA.md` #113.

**RL-003** (account-lockout DoS)
→ IMPLEMENTATION: login (`login_finish_attempt`) — the automatic-lock
check on the success branch removed entirely (Policy A); recovery
(`redeem`) — secret verified before any lock-state branch, and
`recovery_secrets.locked_until` (time-boxed, replacing the former
permanent `permanently_locked` boolean, migration `0020`).
→ REAL TEST: `tests/api_tests.rs::correct_password_succeeds_even_after_max_failed_attempts_trip_the_lock`,
`::wrong_password_still_fails_normally_regardless_of_prior_lock_state`;
`tests/recovery_tests.rs::recovery_redeem_locks_temporarily_but_the_true_secret_always_succeeds`;
`tests/rate_limit_redesign_tests.rs::concurrent_attacker_failures_never_block_the_real_owners_simultaneous_correct_login`
(genuine `tokio::spawn` concurrency, real OPAQUE, real router),
`::owners_correct_login_succeeds_immediately_after_the_account_is_already_locked`,
`::concurrent_recovery_guesses_never_block_the_true_secret_holders_simultaneous_redemption`.
→ OBSERVED RESULT: all pass, including under genuine concurrent
attacker/victim races against the real Postgres-backed router — the real
owner's correct login/redemption succeeds regardless of interleaving with
concurrent attacker failures. **Post-implementation adversarial finding**
(re-running the new suite repeatedly specifically to try to invalidate
it, per this task's own instruction): the recovery race test initially
failed on a rerun — one of 5 concurrent wrong guesses got `403`
(`recovery_locked`) instead of the `401` (`recovery_invalid`) the test
had hardcoded for all 5. Investigated rather than loosened blindly:
under genuine concurrency, exactly one of the 5 concurrent requests is,
non-deterministically, the one whose own `UPDATE` crosses
`MAX_RECOVERY_ATTEMPTS` and correctly reports the lock it just triggered
— the identical real behavior already asserted for the *sequential* 5th
attempt in `recovery_redeem_locks_temporarily_but_the_true_secret_always_succeeds`,
just with *which* concurrent request that is left nondeterministic. This
was the test's assertion being too strict, not an implementation bug —
confirmed by re-running the corrected test 8 times and the full
12-test file 5 times with no further failures. The login-side race test
has no equivalent case (the failure branch always returns the same
`authentication_failed`, never a distinguishing "locked" status), which
is why only the recovery test surfaced this.
→ DOCUMENTATION: this section; `docs/DESIGN_DELTA.md` #113;
`docs/PROTOCOL_SPEC.md`'s "Error protocol" section (the `423 account_locked`
retirement, a documented-contract reversal made only after explicit
user confirmation of the conflict this implementation pass discovered —
see `docs/DESIGN_DELTA.md` #113 for the full account); `docs/API_DESIGN.md`.

**RL-004** (independent per-factor budgets)
→ IMPLEMENTATION: a per-account TOTP-attempt counter during login
(`totp-account:{user_id}` bucket, reusing `RateLimitRepository`),
independent of the password-failure counter; the expensive/cheap
resource-class split (RL-002) independently bounds FROST-ceremony cost.
→ REAL TEST: `tests/rate_limit_redesign_tests.rs::expensive_resource_class_exhaustion_does_not_affect_the_cheap_class`,
`::register_finish_is_bounded_by_the_expensive_tier_not_a_looser_one`.
→ OBSERVED RESULT: exhausting the expensive class via `register/finish`
does not affect `login/start`'s admission; `register/finish` itself is
confirmed bounded by the tight expensive-tier limit, not left under a
looser one after the route-group move.
→ DOCUMENTATION: this section; `docs/DESIGN_DELTA.md` #113.

**RL-005/RL-006**: not concurrency claims, unchanged by implementation —
still evidenced by §4/§6 above and the existing `resolve_client_ip` unit
tests. `docs/RATE_LIMITING_TEST_MATRIX.md`'s recovery-ordering test
(`recovery_error_response_shape_is_unaffected_by_the_reordering_fix`) is
the RL-005-adjacent regression check confirming the response contract
didn't change shape.

**RL-007** (concurrency correctness)
→ IMPLEMENTATION: unchanged mechanism (atomic `INSERT/UPDATE ... RETURNING`
throughout), extended to the new tables.
→ REAL TEST: `tests/rate_limit_redesign_tests.rs::hierarchical_ip_counters_are_not_cross_contaminated_under_a_botnet`-equivalent
coverage is in `rate_limit_tests.rs`; `tests/cross_instance_tests.rs::account_lockout_state_started_on_instance_a_is_visible_on_instance_b`
(two real login failures, one via each of two independent `Router`
instances sharing one pool, final count on the shared account row
confirmed as exactly 2 by direct query).
→ OBSERVED RESULT: pass; no lost updates across instances.
→ DOCUMENTATION: this section.

**RL-008** (limiter-store failure)
→ IMPLEMENTATION: unchanged (fail-closed by construction) — this pass
added the missing real test, not a code change.
→ REAL TEST: `tests/rate_limit_redesign_tests.rs::limiter_store_failure_fails_closed_not_open`
— the real `PgPool` is closed (`pool.close().await`) mid-test, then a
real request is sent against the real router.
→ OBSERVED RESULT: `500`, confirmed — the request never reaches
`next.run()`, closing the "PARTIALLY tested" gap named in §7's table
above.
→ DOCUMENTATION: this section.

**Full regression suite**: `cargo test -p broauth-server` (real Postgres,
`DATABASE_URL` pointed at a live-migrated dev database) — every non-live-docker-gated
test passes; `cargo clippy -p broauth-server --all-targets -- -D warnings`
clean; `cargo fmt --check` clean. Redeployed to the live Docker container
(`docker compose up -d --no-deps --build broauth-server`, after
regenerating the `crates/broauth-server/.sqlx` offline query cache the
Dockerfile's `SQLX_OFFLINE=true` build depends on) — `/health` reports
healthy (DB and all three signers reachable); a live smoke test against
the real running container (`docker run --rm --network broauth_default
curlimages/curl ...`) confirmed the per-client login-tier limit still
engages (5 requests through, 6th rejected with `429` and a real
`Retry-After: 60` header — the new header, live) and the expensive-tier
service-protection mechanism engages under load from multiple distinct
containers.

**Not yet done**: production capacity numbers for the service-protection
layer (RL-002) remain a placeholder pending real load data, as disclosed
throughout every revision of this design; per-admin-session budgeting
remains deliberately deferred (`docs/RATE_LIMITING_DECISIONS.md` §7 item
5, unchanged).

## 8. Failed previous assumptions (explicit, per this task's instruction)

1. **"Per-IP solves abuse"** — disproven, §3–4: defeated by botnets,
   IPv6 rotation, and does nothing for account-targeted attacks by
   construction (an attacker can always choose a fresh source identity;
   they cannot choose a fresh *victim account* without it being visible
   as activity against that specific account).
2. **"Per-account solves abuse"** — disproven as a *complete* answer,
   §2: pre-existence-required endpoints (`register/start` against many
   fresh, never-before-seen emails) have no account to key on yet, so
   per-account alone does nothing against aggregate spam/enumeration
   sweeps across many *different* targets — it only protects a
   *specific already-targeted* account. Both dimensions are required
   together, not either alone.
3. **"Global ceiling is harmless"** — disproven, §7 RL-002: it is cheap
   to trigger and its effect, while not literally indefinite, is
   cheaply renewable every window, which is a practical DoS.
4. **"/64 identifies a user"** — disproven, §3, with citations in both
   directions (under-buckets large allocations, over-buckets shared
   CGNAT/hosting prefixes).
5. **"Correct password should always bypass lock"** — not assumed;
   proven in §5 to introduce no new attacker capability, with the
   credential-stuffing residual named honestly rather than hidden.
6. **"Correct recovery secret should always bypass permanent lock"** —
   not assumed; proven in §6 via the entropy argument, and shown
   *stronger* than the login case since no realistic external-guess
   corpus threatens a 256-bit random secret.

## 9. Relationship to `docs/SECURITY_RELEASE_MATRIX.md`

Unchanged from revision 1's conclusion: the existing "Abuse controls:
PASS" row was accurate for what it tested and does not reflect RL-001
through RL-004 as scoped in this revision. Not corrected here — this
document is analysis, not the release gate — see "Release impact" in the
chat response.
