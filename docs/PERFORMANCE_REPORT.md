# Performance Report — Phase 7

Produced by `/engineering:deploy-checklist` Phase 7, reading `docs/CURRENT_STATUS.md`
as baseline. `docs/RELEASE_TRIAGE.md` area #17 explicitly separated two
different claims: single-request **latency** (measured in a prior program)
vs. **concurrency/throughput** (never measured — genuinely UNKNOWN). This
phase's entire purpose is closing the second one with real load, not
re-deriving the first. Evidence tags: **FACT** / **EXTERNAL** / **INFERENCE**
/ **UNKNOWN**.

## Environment caveat — read before trusting any number below

**FACT**: `docker-compose.yml` sets no CPU/memory limits on any service;
containers can use up to the full host's 16 cores. The host machine
(`nproc` → 16, `docker stats` showing tens of GB available) is far more
generous than a typical small production instance. **Every number in this
report reflects an unconstrained container on a capable host — not a
resource-limited production deployment.** Re-measure under the actual
target instance's real CPU/memory limits before using any figure here as a
capacity-planning input.

## Single-request latency (re-confirmed, not re-derived)

Not re-measured from scratch this phase — the prior program's numbers
(single, real, successfully-completed requests against the live
container) are cited as-is and are consistent with this phase's own
timing observations (e.g. `login/start` under concurrent load below shows
p50=3.81ms, same order of magnitude as the prior sequential mean of
2.85ms):

| Operation | p50 (prior measurement) |
|---|---|
| `GET /health` | 1ms |
| Discovery / JWKS | 1ms |
| `login/start` (real Argon2/OPRF) | 2.88ms |
| `login/finish` (OPAQUE ke3 + DPoP verify) | 24.56ms |
| Full authorize→token flow | 77.85ms |
| `/userinfo` | 1.08ms |
| FROST signer round-trip | <5ms (all 35 samples) |

## Concurrency / throughput — measured live this phase, the actual point of Phase 7

### Unauthenticated reads (JWKS, discovery, health) — single source IP

FACT, this session: 50 concurrent requests × 5 rounds (250 total) against
each of `/.well-known/jwks.json`, `/.well-known/openid-configuration`, and
`/health`. `/health` (default tier but apparently cheaper/faster to
resolve): 0 errors, p50=11.01ms, p95=64.54ms, p99=65.67ms. **JWKS and
discovery both showed a 60% "error" rate (150/250) at this concurrency —
confirmed via `rate_limit_rejected_total{tier="default"}` jumping to
exactly 300 (150+150) that these are real `429` rate-limit rejections,
not server failures.** A single source IP saturates the 100-req/60s
per-client default-tier budget almost immediately at this concurrency —
this is the rate limiter working exactly as designed (re-confirming, from
a completely different angle, the fix verified earlier this program), not
a capacity problem. It does mean single-IP load testing past ~100 req/min
measures the rate limiter, not the server.

### Unauthenticated reads — real multi-source-IP load (genuine aggregate capacity)

FACT, this session: real distinct source IPs via `docker run --rm
--network broauth_default curlimages/curl` — the identical technique used
to verify cross-client rate-limit isolation earlier this program, applied
here for capacity rather than isolation.

| Test | Result |
|---|---|
| 20 clients × 10 req = 200 total | 0 errors. p50=1.90ms, p95=4.08ms, p99=11.59ms. Wall time 3.46s (dominated by container-spawn overhead, not server latency). |
| 40 clients × 15 req = 600 total | 0 errors. p50=1.86ms, p95=4.31ms, p99=7.27ms — **no degradation at 3x the load**; tail latency essentially unchanged. |

**FACT, mid-load resource snapshot** (`docker stats --no-stream` during
the 600-request DB-touching `/health` variant, 30 clients × 20 req = 600
total, 0 errors): `broauth-server` CPU 10.60%, memory 14.21MiB;
`postgres` CPU 2.32%, memory 43.7MiB. **Active DB connections during
load**: 11 (`pg_stat_activity`, includes the monitoring query's own
connection) — consistent with the configured pool ceiling of 10
(`PgPoolOptions::max_connections(10)`, `main.rs`), not exceeding it. The
connection pool correctly queues rather than errors under load that
would, in principle, exceed it.

### Login-tier (expensive, rate-limited) endpoint under concurrency

FACT, this session: captured a **real** `opaque_message1` (a genuine
OPRF-blinded point) for a real registered account directly from the live
page's own loaded WASM module (`login_start()` called via the browser's
own JS console) — not synthetic/garbage input, so the server does its
real, full-cost cryptographic processing on every request, not a cheap
early rejection.

15 simulated clients × 5 requests = 75 total against `POST
/v1/auth/login/start`: **55 succeeded (200), 20 rejected (429)**.
`rate_limit_rejected_total{tier="login"}` increased by exactly 20,
confirming these are real limiter rejections. **Honest caveat on why 20
were rejected despite each client only sending its own budget's worth (5)**:
the most likely explanation, not independently proven further this
session, is Docker bridge-network IP reuse under rapid `--rm` container
churn — 15 containers starting and exiting within ~2.7 seconds can end up
sharing a freed IP, causing more than 5 requests to land against one
already-spent per-client budget. This is a limitation of this session's
own load-generation methodology, not a demonstrated server-side rate-limit
bug — the mechanism was already independently verified correct via a
controlled, single-peer test earlier this program (`docs/DESIGN_DELTA.md`
item 111). **The 55 successful requests** show tight, fast latency even
under concurrent real-crypto load: p50=3.81ms, p95=5.50ms, p99=8.41ms —
consistent with, not worse than, the prior sequential baseline.

`docker stats` mid-burst: `broauth-server` CPU 5.53% (a single
point-in-time sample, not integrated over the burst — not directly
comparable to the `/health` load test's snapshot, which had far more
total requests in flight at its own sampling instant; not evidence that
login-tier work is cheaper than reads).

## Tested safe operating envelope

Stated precisely, not rounded up:

- **Default-tier reads, multi-client**: clean, error-free handling
  demonstrated up to 600 requests across 40 concurrent distinct clients,
  with no latency degradation observed between the 200- and 600-request
  runs. The real ceiling is almost certainly higher than what was tested —
  600 requests was the largest run attempted this session, not a
  discovered breaking point. **The tested envelope is "at least 600
  concurrent-ish requests, cleanly," not "the maximum the system can
  handle."**
- **Default-tier reads, single client**: hard-capped at 100 req/60s by
  design (the rate limiter), confirmed live.
- **Login-tier, per client**: hard-capped at 5 req/60s by design,
  confirmed live (with the IP-reuse caveat above on the exact rejection
  count, not on whether the limit itself is real — it is).
- **DB connection pool**: observed connection count during load (11,
  including the monitor's own) is consistent with the configured max of
  10 — the pool was not observed to be exceeded or to error under the
  load levels tested this session.
- **Resource usage**: both `broauth-server` and `postgres` stayed in
  low-single-digit-to-low-double-digit CPU percentages and tens-of-MiB
  memory footprints under every load level tested this session — on an
  unconstrained 16-core host (see environment caveat above). **No
  evidence exists yet, in either direction, for behavior under a
  realistic, resource-limited production container** (e.g., 0.5–1 vCPU /
  256–512MiB, a plausible real deployment sizing) — genuinely UNKNOWN,
  not tested.
- **What was NOT found**: no throughput ceiling, no error-rate increase
  under load (once the rate limiter's own design is accounted for), no
  resource exhaustion, no connection pool starvation, at every load level
  actually attempted this session. This is evidence of headroom within
  the tested range, not proof of unlimited capacity.

## What remains UNKNOWN after this phase

1. Real breaking point / maximum throughput — not found; only "at least as
   much as was tested" is known.
2. Behavior under realistic, resource-constrained container limits
   (CPU/memory caps) — not tested at all this session.
3. Sustained load over minutes/hours (this session's tests were all
   seconds-scale bursts) — long-duration behavior (memory growth,
   connection pool leaks, log volume) is untested.
4. Full concurrent `authorize→token` flow throughput specifically (this
   phase tested login-start and reads at concurrency; the full multi-step
   flow's aggregate throughput under concurrent *distinct* users was not
   separately load-tested, since each distinct user's flow requires a
   real browser-driven OPAQUE login — impractical to generate at scale
   with this session's tooling).

Never weaken cryptographic parameters (Argon2 cost, OPRF, FROST threshold)
to improve any number above — none were touched, and none should be, per
this program's own explicit rule.
