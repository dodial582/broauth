# Rate-Limiting Design Decisions (Revision 2)

**Supersedes revision 1's recommendation** ("check per-client before
global"), which `docs/RATE_LIMITING_SECURITY_MODEL.md` revision 2 §1
shows cannot prove RL-001 — reordering two checks does not change which
requests increment a shared counter. This revision keeps actor fairness
and service protection as two separate mechanisms throughout, compares
candidate architectures for each without preselecting a winner, then
states a recommendation with its reasoning made explicit. No production
code is changed here.

## 0. Falsification status

Every recommendation in this document has since been attacked with real
adversarial concurrent simulations (real multi-threaded tokio tasks, plus
exhaustive `loom` interleaving exploration for the lockout state machine)
against an in-memory model sharing this design's atomicity semantics —
see `docs/RATE_LIMITING_FALSIFICATION_RESULTS.md` and
`tools/rate_limit_falsification/`. All eight invariants in scope for a
concurrency attack survived, each with a matched legitimate-user
coexistence case demonstrated alongside the attack case, including a
required positive control proving the harness can detect the real,
already-live bug it claims the new design avoids. This is model-level
evidence for the design recommended below, not a substitute for the real
implementation tests `docs/RATE_LIMITING_TEST_MATRIX.md` still requires.

## 0a. Implementation status (2026-08-31)

**IMPLEMENTED + INTEGRATION-VERIFIED.** Every recommendation in this
document is now built and proven against the real Postgres-backed
`axum::Router`, real OPAQUE flows, real concurrent attacker/victim
requests, and the redeployed live container — see
`docs/RATE_LIMITING_SECURITY_MODEL.md` §7a for the per-invariant
IMPLEMENTATION → REAL TEST → OBSERVED RESULT → DOCUMENTATION record, and
`docs/DESIGN_DELTA.md` #113 for the full change account. One design
decision surfaced only during implementation, not during this document's
own design pass, and was resolved by asking rather than deciding
unilaterally: `docs/PROTOCOL_SPEC.md` had already documented today's
login lockout (`423 account_locked` surviving a valid proof) as a
deliberate, disclosed enumeration-vs-clarity tradeoff — Policy A, as
recommended in §4 below, directly reverses it. The project owner
confirmed implementing Policy A as designed and retiring the documented
code; `docs/PROTOCOL_SPEC.md`/`docs/API_DESIGN.md` were updated
accordingly. No equivalent documented tradeoff existed for recovery, so
its ordering fix proceeded without needing the same confirmation.

Two items remain open, unchanged from §7 below: the service-protection
layer's actual capacity/refill numbers (still a placeholder pending real
production load data) and per-admin-session budgeting (still deferred,
not release-blocking).

## 1. Architecture comparison, actor-fairness layer

Evaluated against: security, fairness, abuse resistance, distributed
consistency, latency, memory/state cost, DoS resistance, failure
behavior, operational complexity, false positives, false lockouts,
recovery behavior.

| Architecture | Security | Fairness | Abuse resistance | Distributed consistency | Latency | Memory/state | DoS resistance | Failure behavior | Op. complexity | False positives | False lockouts | Recovery behavior |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Per-IP only** (any algorithm) | Low for account-targeted/credential-stuffing (no account signal at all) | Fails under NAT (over-restrictive) and botnets/IPv6 (under-restrictive) | Low — zero-cost rotation (§3 of security model) | N/A to this axis alone | Low (single lookup) | Low | Low | N/A | Low | High under NAT | N/A (no lock concept) | N/A |
| **Per-account only** | Strong for a *specific targeted* account; zero coverage for spam/enumeration across many fresh accounts | Perfect for the targeted-account case; none for the many-targets case | Medium — attacker can't multiply against one victim, but can spray across unlimited fresh targets for free | N/A alone | Low | Low (one row per active account under attack) | Low against spray attacks | N/A | Low | Low | **High under Policy B** (today's shape) | Depends entirely on lock policy (§3) |
| **Per-client (`client_id`) only** | Strong for OIDC-token/authorize abuse by one RP; zero coverage for anything else | Good, narrow scope | Medium, narrow scope | N/A alone | Low | Low | Low outside its scope | N/A | Low | Low | N/A | N/A |
| **Hierarchical limits** (nested: per-actor dimensions evaluated independently, combined via AND, each disjoint) | **Strong** — no single dimension has to carry the whole burden; a gap in one (IP) doesn't defeat the others (account, client) | **Strong** — disjoint-by-construction is exactly what RL-001 requires | **Strong** — attacker must simultaneously evade IP shaping, account counting, and client scoping | Achievable — each dimension is its own independent counter set, no cross-dimension coordination needed | Low-moderate (multiple lookups, parallelizable) | Moderate (multiple counters per request) | Strong within its own scope; does not address aggregate capacity (that's §2, separate) | N/A | Moderate — more moving parts than one bucket, but each part is simple | Low, if each dimension's false-positive shape is tuned independently | Depends on the account-dimension's *lock policy*, not the hierarchy itself | Depends on lock policy |
| **Multi-dimensional token bucket** (same dimensions, token-bucket algorithm instead of fixed window) | Same as hierarchical limits, plus smoother admission (no boundary-burst) | Same | Same | Achievable in Postgres via an atomic read-modify-write, more arithmetic per request than a plain counter | Slightly higher than fixed window (more computation per request) | Similar | Same as hierarchical | N/A | Higher (rate/refill parameters to tune per dimension) | Lower than fixed window at window boundaries | Same as hierarchical (policy-dependent) | Same |
| **Sliding window (log-based)** | Same coverage as whichever dimensions it's applied to | Same | Same | Achievable but requires storing individual request timestamps, not just a count — real storage growth, real query cost | Higher (range query per check) | **High** — O(requests-in-window) storage per bucket, not O(1) | Same as its dimensions | N/A | Higher | Lowest false-positive rate at boundaries | Policy-dependent | Policy-dependent |
| **Sliding-window counter approximation** (weighted average of adjacent fixed windows) | Same coverage | Same | Same | Achievable, moderate SQL complexity | Low-moderate | Low (still O(1) per bucket, two windows read) | Same | N/A | Moderate | Better than plain fixed window, worse than true sliding log | Policy-dependent | Policy-dependent |

**No architecture in this table solves RL-001 by itself without the
account and client dimensions present** — the algorithm (fixed window,
token bucket, sliding window) is orthogonal to *which identity dimensions
exist*. This is why revision 1's mistake was not "picked the wrong
algorithm" — it never had an account-dimension budget shaped correctly,
and no algorithm change would have fixed that.

## 2. Architecture comparison, service-protection layer

The service-protection layer has a different job (§1 of the security
model): shed load once real aggregate demand threatens the deployment's
own capacity. Its evaluation criteria weight differently — recovery
behavior (how fast does the deployment stop shedding once the burst
passes) and DoS resistance (how expensive is it for an attacker to
trigger shedding cheaply) matter most.

| Architecture | DoS resistance (cheap to trigger?) | Recovery behavior | Distributed consistency | Op. complexity | Notes |
|---|---|---|---|---|---|
| **Fixed window, 60s, per-route** (today) | Poor — 250 requests, any distinct 250 sources, triggers it | Poor — once triggered, *every* caller on that route is shed for up to the remainder of a 60-second window, and it renews identically every window (§ RL-002) | Sound (SQL-computed window) | Lowest, already built | The core problem: window length was inherited from the actor-fairness tier's own window, never chosen for capacity-shedding purposes |
| **Fixed window, short (e.g. 1–5s), per-resource-class** | Better — same trigger cost in absolute requests, but a shorter window means the *rate* required to sustain shedding is much higher, and recovery is proportionally faster | Better — sheds for seconds, not up to a minute | Sound, same mechanism | Low — same primitive, different constant | Still has the fixed-window "thundering herd at the boundary" property: all shed traffic can retry in a burst right at window reset |
| **Token bucket, Postgres-backed, per-resource-class** | Better still — smooths admission, no discrete window edge for a thundering herd to target | Best — tokens refill continuously, so the transition out of shedding is gradual, not a cliff | Achievable atomically (single `UPDATE` computing `tokens = min(capacity, tokens + elapsed*rate)`), no new infrastructure | Moderate — more arithmetic, needs careful atomic read-modify-write same as the fixed-window counter already uses | Best fit for *this specific layer's* goals; the smoothness that made it unnecessary complexity for the actor-fairness layer (§1) is exactly what's valuable here |
| **External distributed store (Redis) token bucket** | Same as Postgres-backed | Same | Same | **Higher — new infrastructure dependency, new failure domain** (a new single point of failure to reason about under RL-008, new deployment/monitoring/backup surface) | Rejected for this pass: no evidence Postgres's per-request write cost is actually a bottleneck at this project's scale; introduces a new failure mode to fix a problem that doesn't require it |
| **Per-resource-class ceilings, split cheap vs. expensive (FROST)** | N/A (orthogonal axis — this is about *what* is metered, not the algorithm) | N/A | N/A | Low addition over any of the above | Directly addresses RL-004's cross-cutting finding that a FROST ceremony (real 3-party network round trip, real threshold signing) shares a budget today with a cheap OPAQUE-only call |

## 3. Recommended architecture

**Actor-fairness layer: hierarchical limits, disjoint per-dimension
counters, fixed-window algorithm retained** (the algorithm was never the
problem, §1's table shows no algorithm choice changes fairness coverage
by itself):

- Per-IP (existing, IPv6 caveat: §5 below — kept as a service-protection
  input, not relied on for fairness).
- Per-account/subject: for `login/finish` and `recovery/redeem`, an
  independent counter keyed on the account being authenticated *as*
  (looked up before knowing if the caller is friend or foe, same as
  today's lockout already does) — but see §4 for what happens at that
  counter's threshold, which is the actual fix, not the counter's mere
  existence.
- Per-`client_id`: new, for `/v1/oidc/token` and `/v1/oidc/authorize` —
  a malicious or compromised RP's traffic must not be able to push
  `default` tier's shared ceiling against unrelated RPs and users.
- Per-authenticated-session/admin-identity: new, for `admin_tier` — key
  additionally on the acting admin's identity (available from the
  already-required `AdminSession`), not just client IP, so two admins
  sharing an office IP don't share a budget, and one admin's credential
  used from many IPs doesn't dodge one.
- Per-factor: new, a genuine per-account TOTP-attempt counter during
  login, closing the RL-004 MFA-guessing gap named in the security model
  — reachable only post-password-proof (unchanged), but no longer
  unlimited within that constraint.

**Service-protection layer: Postgres-backed token bucket, short refill
window, split into (at least) two resource classes** — "cheap" (OPAQUE/DB
calls) and "expensive" (FROST-ceremony-triggering: `register/finish`,
`recovery/redeem`) — replacing today's 60-second fixed-window global
ceiling. Numbers themselves (`bucket capacity`, `refill rate`) remain
UNKNOWN pending real load/capacity data (unchanged gap from revision 1),
but the *shape* — continuous refill, no discrete window edge, resource-
class-aware — is what closes RL-002's "cheap to trigger, slow to recover"
finding regardless of the exact numbers chosen later.

## 4. Login/recovery lockout: recommended policy, compared

| Policy | Security-model §5 finding | False lockouts | Residual credential-stuffing exposure | Complexity | Recommendation |
|---|---|---|---|---|---|
| **A — proof-priority** (lock never blocks an already-`Valid` proof) | No new attacker capability (proven, §5/§6) | **Eliminated** for the true owner | Same as a system with no lockout at all — named honestly, not hidden | Small — remove one check on the success branch | Minimum viable fix; closes RL-003 completely |
| **B — strict lockout** (today) | Blocks `Valid` too | **Proven live**, the actual RL-003 violation | Marginally lower (a one-time delay up to the lock duration) at the cost of imposing that same delay on the real owner whenever anyone else trips the lock | None — already deployed | Reject — this is the vulnerability, not a mitigation for it |
| **C — escalating per-account delay, never an outright block** | No new attacker capability against a non-credential-holder (delay resets to zero only on `Valid`, same load-bearing fact as Policy A) | **Eliminated** — owner is delayed at most, never denied | **Lower than Policy A** against a *targeted dictionary attack* on one account (delay accumulates per failure regardless of source, unlike Policy A's flat per-IP/global bound) — but identical to Policy A against a credential-stuffing attacker who succeeds on their first real attempt (no failures to accumulate delay from) | Larger — needs a "next allowed attempt time" column and comparison, not just a boolean flag | Strongest fairness+resistance combination, at real but bounded added complexity |

**Recommendation: Policy A now, Policy C as a tracked follow-up.** Policy
A is provably sufficient to close RL-003 (the release-blocking finding)
with a small, well-understood change; Policy C's added protection is real
but narrow (specifically: a sustained dictionary attack against one
already-identified account, a materially rarer scenario than the
untargeted credential-stuffing and lockout-DoS patterns this review was
triggered by) and its complexity is a genuine product/security-posture
call, not purely an engineering one — named in "Unresolved questions."

Applied identically to recovery (`recovery/redeem`): verify the secret
before checking `permanently_locked` (mirrors login's already-correct
check ordering elsewhere in that same function), so a correct match
always succeeds and resets state — proven safe in the security model §6
with a stronger margin than login's, since there is no realistic external
corpus to stuff against a 256-bit random secret. As defense-in-depth, also
convert the permanent lock into a time-boxed one (matching login's 900s
pattern) — costs nothing additional once the ordering fix is made, and
removes "permanent, attacker-triggerable, no self-service path" as a
description of any state this system can reach.

## 5. IPv6, stated as what it actually is

Per the security model §3, no prefix width is an identity guarantee. The
recommendation is to stop treating IP (v4 or v6) as an actor-fairness
input at all for the endpoints that have a stronger identity available
(account, client) — it remains useful *only* as a service-protection-layer
input (raising the constant-factor cost of triggering the token bucket
cheaply) and as the sole per-client signal for endpoints that genuinely
have no account/client concept yet (e.g. `register/start`, before an
account exists). Where IP is used at all, `/64` is kept as the default
prefix width for IPv6 — not because it "identifies a user" (disproven),
but because it is a reasonable, tunable constant-factor cost multiplier
consistent with the smallest real-world allocation RFC 6177 names,
explicitly flagged in "Unresolved questions" as an operational tuning
knob, not a security guarantee.

## 6. What was deliberately not built (carried forward, still valid)

- **Redis/external cache** — rejected for the same reason as revision 1
  and re-confirmed in §2's table: no evidence the bottleneck is
  Postgres write throughput, and it adds a new failure domain to solve a
  problem that's actually about counter *shape*, not counter *store*.
- **Per-tenant dimension** — N/A, single-tenant-per-deployment by design.
- **CAPTCHA/proof-of-work** — a real product/UX decision, out of scope
  for an engineering-only pass unless the project owner asks for it.
- **True sliding-window log** — rejected for the actor-fairness layer
  (§1's table: unbounded per-bucket storage growth for a precision gain
  this project has no evidence it needs); reconsidered and still rejected
  for the service-protection layer in favor of the token bucket, which
  gets the same "no discrete edge" property at O(1) storage.

## 7. Unresolved questions (the project owner's decisions, not made
   unilaterally here)

1. Policy A now vs. Policy C now — Policy A is recommended as sufficient
   to close the release blocker; Policy C is a strictly stronger, more
   complex follow-up. Confirm which to build first.
2. IPv6 prefix width (`/64` default recommended, tunable) — a real
   trade-off with no universally correct answer and no production traffic
   yet to measure against.
3. Service-protection-layer token-bucket capacity/refill numbers for both
   resource classes — genuinely unknown without real load/capacity data;
   ship with a conservative placeholder (matching how the existing tiers
   started) or commission a load test first?
4. Whether the defense-in-depth "convert permanent recovery lock to
   time-boxed" change should use the same 900s as login, or a different,
   possibly longer duration given recovery's higher-stakes nature
   (full re-issuance of a credential) — a product/security-posture call.
5. Whether per-admin-session budgeting for `admin_tier` is worth doing in
   the same pass as the release-blocking fixes, or tracked separately —
   it is not itself release-blocking (no live exploit demonstrated against
   it), named for completeness per this task's "authenticated session"
   dimension requirement.
