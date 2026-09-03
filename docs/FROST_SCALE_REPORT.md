# FROST Signing Throughput at 100k-User Scale

> ## ⚠️ CORRECTION — superseded ceiling numbers (see DESIGN_DELTA item 140)
>
> **The "where does it break" half of this report is contaminated by the
> measurement harness and its ceiling numbers must not be cited.** The
> floor results (28 and 56 req/s) stand and have since been reproduced
> under *shipped production* rate-limit configuration.
>
> Two confounds were found afterwards, each demonstrated by changing only
> the harness and re-running the same artifact:
>
> 1. **`docker-proxy`**, a userland TCP relay, sat in the measurement path
>    for every number below. At a sustained 1800 req/s the same artifact
>    showed **p99 542.4ms through the relay vs 24.9ms direct to the
>    container** — ~22x tail inflation from infrastructure that is not part
>    of BroAuth and appears in no `docker stats` output.
> 2. **The load generator was single-threaded** (`#[tokio::test]` defaults
>    to `current_thread`). At an identical 2500 req/s target: **467.8 req/s
>    / 92.72% errors** single-threaded vs **2201.0 req/s / 48.90% errors**
>    with 8 worker threads — a 4.7x swing from the harness alone.
>
> Consequently the claim below that the ceiling is the container's 1024 fd
> ulimit is **withdrawn**. Across every level re-run — including a 2500
> req/s collapse — the coordinator logged **zero** `Too many open files`.
> The fd limit is now raised to 65536 as hardening, but it was **not shown
> to be the binding constraint**, and the server's true ceiling is
> **UNKNOWN**: every observed break happened where the harness itself was
> demonstrably limiting. Best sustained clean measurement on the current
> artifact is **1795 req/s, p99 28.8ms, 0.00% errors — 64x the floor**.


**Scope: exactly one question.** 100k active users on 3600s access tokens
implies a floor of ~28 refreshes/sec sustained (100000/3600 = 27.8), and
every refresh mints an `id_token` via a live 2-of-3 FROST signing ceremony
against the real, separate `broauth-signer` processes over the network.
Does that hold at 28 req/s? At 56 req/s (2x headroom)? Where does the real
system actually break, and why?

This is **not** a production-readiness audit and does not change the
project's standing release decision. See `docs/SECURITY_RELEASE_MATRIX.md`
for that — the only open item there remains the external audit.

**Artifact tested:** git SHA `b76848c9bdf867998ca8535817a39503bd238e81`
(HEAD, unchanged for the whole of this measurement — no commits were made
during this session). Two `broauth-server` images were built from this
same source tree, differing only in a temporary, fully-reverted
rate-limiter bypass (see below):

| Image | Purpose |
|---|---|
| `sha256:ede0c084673b3f9b01f0f0a3ffedae0b764d922c8e38b82b5a406daa9e3bc1b1` | rate-limit bypass active — used for every measurement in this report |
| `sha256:6cfc7e3004780bba14d837ba1ea78387f0398ce0f318ac5f2e563c56d3ad4b3b` | bypass reverted, rebuilt from the clean committed source — the image left running when this session ended |

Signers/Postgres were not rebuilt: `signer1` `sha256:1c1203cc…`, `signer2`
`sha256:fcac1176…`, `signer3` `sha256:9e421e81…`, `postgres`
`sha256:a6638641…`.

---

## 1. Per-ceremony cost (code-cited, then empirically confirmed)

Every `id_token` mint — both on `authorization_code` and `refresh_token`
grants — goes through exactly one call: `id_token::build_id_token` →
`credential::frost_sign` → `credential::frost_sign_ceremony`
(`crates/broauth-server/src/id_token.rs`, `crates/broauth-server/src/credential.rs`).

**Round trips.** `frost_sign_ceremony` is a real two-round FROST ceremony,
`min_signers = 2` (`docker-compose.yml:144`, 2-of-3 threshold, signer list
order `signer1, signer2, signer3`):

- **Round 1** (`credential.rs`, the `for signer in &issuer.signers` loop):
  tries signers in list order, `POST {signer}/sign/round1`, and **stops as
  soon as 2 have answered** — under healthy conditions this is exactly 2
  sequential HTTP calls (to signer1, then signer2), not 3.
- **Round 2** (`credential.rs`, the `for signer in &participants` loop):
  `POST {signer}/sign/round2` to the same 2 participants, again
  sequentially, not concurrently (no `join_all`/`try_join_all` anywhere in
  this path — confirmed by reading the whole function, not assumed).

So the real cost of one `id_token` mint, healthy path: **4 sequential
outbound HTTP round trips, to 2 of the 3 signer processes.** A signer down
adds one more round-1 attempt (tries the 3rd) before failing over — this
is exercised directly in §4 below.

**Connection setup.** `http_client: reqwest::Client` is a single instance
shared via `AppState` (`crates/broauth-server/src/state.rs:37`,
constructed once in `main.rs:115` — `reqwest::Client::new()`), so under
sustained load there is no new TCP handshake per ceremony; `reqwest`'s own
connection pool keeps the sockets to each signer warm. Signer traffic is
plain HTTP inside the docker network (no TLS to signers), only the public
edge terminates TLS.

**The advisory lock is per-key, not global — confirmed two ways.**
`SessionRepository::revoke_and_create`
(`crates/broauth-server/src/repository/sessions.rs:137-170`) opens the
lock as:

```sql
SELECT pg_advisory_xact_lock(hashtextextended($1, 0))
```

with `$1 = dpop_jkt` — the hash key is derived from the caller's own DPoP
key, so two different users' refreshes hash to (for all practical
purposes) different lock keys and never contend with each other. That's
the code claim. Empirically: this report's own Level A→C-bisect runs
(§3) round-robin refreshes across up to 800 **distinct** `dpop_jkt`
values and scale cleanly, with flat p50 latency (4–10ms), from 28 req/s
all the way to 2000 req/s. A global lock serializing all refreshes behind
one key would cap throughput at roughly `1 / mean_ceremony_time` (≈400–500
req/s at the ~2ms mean ceremony cost measured here) with p50 growing
linearly with offered load well before that point — neither happened.
This is direct empirical disconfirmation of cross-key serialization, on
top of the code citation.

**Postgres connection pool is not held during the ceremony.**
`main.rs:97-98` sets `PgPoolOptions::new().max_connections(10)`. In
`refresh_token_grant` (`crates/broauth-server/src/routes/oidc/token.rs`),
`sessions.revoke_and_create(...).await?` opens, uses, and **commits** its
own transaction before `build_id_token` (and therefore the 4-round-trip
signer ceremony) is ever called — confirmed by reading the statement
order, not assumed. So the ~2-10ms network cost of a ceremony is never
charged against the 10-connection pool. `pg_stat_activity` count stayed
flat at 19 (cluster-wide, includes non-pool connections) across every
load level up to and including the level that broke (§3) — no pool
exhaustion at any point.

---

## 2. Load generator

New file: `crates/broauth-server/tests/frost_scale_load_gen.rs` (`#[ignore]`d
so it never runs under plain `cargo test`; individually invoked, see the
file's own doc comment). Committed alongside this report.

Each simulated actor is a **real, distinct end-to-end account**: real
OPAQUE registration, real OPAQUE login, real `authorize`/`authorize/complete`
cookie flow, real PKCE `authorization_code` exchange — the exact sequence
already proven in this repo's `full_oidc_e2e_live_docker.rs`, reused
function-for-function. Each actor ends up holding a real, live,
un-rotated refresh token bound to its own DPoP key, then gets refreshed
repeatedly against `http://localhost:8080` directly (this project's own
established live-docker-test target, bypassing the `nginx` TLS layer —
that layer was already proven separately in DESIGN_DELTA item 117/release
blocker 4 and isn't part of what this report measures). Load is
**open-loop** (`tokio::time::interval` fires a new request every `1/rate`
seconds regardless of in-flight completions) — the correct methodology
for a ceiling test, since a closed-loop generator silently throttles
itself to whatever the server can keep up with and hides the real
saturation point.

### Rate-limiter bypass — disclosed and fully reverted

At shipped values, `/v1/oidc/token` is gated by **three independent rate
limits**, all far below the 28 req/s floor being tested:

- `DEFAULT_RATE_LIMIT = 100` per 60s, per client IP (`default_tier`)
- `CLIENT_RATE_LIMIT = 100` per 60s, per OAuth `client_id`
  (`client_dimension_admits`, called directly from
  `routes::oidc::token::token`)
- `SERVICE_CHEAP_CAPACITY = 250` / `SERVICE_CHEAP_REFILL_PER_SECOND ≈ 4.17/s`
  — a **global** continuous-refill bucket shared by all "cheap"-tier
  traffic combined, i.e. every client, every IP, combined

The load generator's actors necessarily share one source IP (one test
host) and, realistically, one OAuth `client_id` (the single-RP shape a
real 100k-user deployment would actually have). Left at shipped values,
the third bucket alone caps *all* traffic at ~4.17 req/s regardless of
signer capacity — this would measure the rate limiter, not the FROST
signers, and would fail even Level A by three orders of magnitude before
a single signer ceremony's capacity was ever tested.

Per this task's own explicit instruction, this was **deliberately
bypassed for the duration of measurement only**: `LOGIN_RATE_LIMIT`,
`DEFAULT_RATE_LIMIT`, `CLIENT_RATE_LIMIT`, `EXPENSIVE_RATE_LIMIT`, and the
two `SERVICE_*_CAPACITY`/`SERVICE_*_REFILL_PER_SECOND` pairs in
`crates/broauth-server/src/rate_limit.rs` were temporarily raised
(each edit marked inline `TEMPORARY, FOR docs/FROST_SCALE_REPORT.md
CAPACITY MEASUREMENT ONLY`), the image rebuilt, measured, then **reverted
exactly via `git checkout -- crates/broauth-server/src/rate_limit.rs`**
and rebuilt again. `git diff` against HEAD shows zero residual change to
that file. The currently-running `broauth-server` container
(`sha256:6cfc7e30…`) is the reverted build — verified live: a burst of 7
`register/start` calls from one IP now gets `400 400 400 400 400 429 429`,
confirming `LOGIN_RATE_LIMIT = 5` is back in force.

**Out-of-scope but worth flagging, not investigated further here**: at
shipped values, none of these three limits could support a real
single-RP 100k-user deployment's 28 req/s refresh floor — the global
"cheap" bucket alone is ~6.7x too tight. This is a rate-limiter *policy*
question (the values aren't currently env-configurable), separate from
the FROST-capacity question this report answers, and is not addressed
here per the task's explicit scope.

---

## 3. Measured throughput

All runs: real actors, real DPoP proofs, real network calls, live docker
stack. "Ceremony" columns are read from the app's own
`signer_latency_seconds` Prometheus histogram (`/metrics`), scraped
immediately before and after each level and diffed — this isolates the
FROST ceremony's own cost from the rest of the request (DB checks, rate
limiting, etc.).

| Level | Target | Achieved | Offered/Completed | p50 | p95 | p99 | p99.9 | max | Errors | Ceremony mean |
|---|---|---|---|---|---|---|---|---|---|---|
| **A (the 100k floor)** | 28 req/s | 28.01 req/s | 1821/1821 | 10.2ms | 12.1ms | **12.9ms** | 14.3ms | 18.1ms | **0.00%** | ~2.58ms |
| **B (2x headroom)** | 56 req/s | 56.00 req/s | 3641/3641 | 8.6ms | 10.5ms | **11.2ms** | 13.6ms | 19.5ms | **0.00%** | ~2.50ms |
| C-ramp 75 | 75 | 74.99 | 2251/2251 | 7.5ms | 9.8ms | 10.9ms | 14.3ms | 19.7ms | 0.00% | — |
| C-ramp 100 | 100 | 99.99 | 3001/3001 | 6.5ms | 7.7ms | 8.6ms | 11.0ms | 18.9ms | 0.00% | — |
| C-ramp 150 | 150 | 149.96 | 4501/4501 | 5.6ms | 6.6ms | 7.8ms | 11.8ms | 17.6ms | 0.00% | — |
| C-ramp 200 | 200 | 199.95 | 6001/6001 | 5.1ms | 6.0ms | 7.6ms | 9.9ms | 16.3ms | 0.00% | — |
| C-ramp 300 | 300 | 299.92 | 9001/9001 | 4.3ms | 5.2ms | 6.6ms | 11.6ms | 38.7ms | 0.00% | — |
| C-ramp 400 | 400 | 399.87 | 12001/12001 | 4.1ms | 5.2ms | 6.5ms | 14.2ms | 16.0ms | 0.00% | — |
| C-high 600 | 600 | 599.79 | 18001/18001 | 4.0ms | 5.1ms | 6.7ms | 14.2ms | 18.5ms | 0.00% | — |
| C-high 900 | 900 | 899.60 | 27001/27001 | 4.1ms | 5.1ms | 7.5ms | 17.7ms | 31.9ms | 0.00% | — |
| C-high 1300 | 1300 | 1299.20 | 39000/39000 | 4.5ms | 6.4ms | 13.1ms | 26.0ms | 47.4ms | 0.00% | — |
| C-high 1800 | 1800 | 1798.60 | 54000/54000 | 5.2ms | **99.8ms** | **374.5ms** | 415.5ms | 450.5ms | 0.00% | — |
| **C-bisect 2000** | 2000 | 1998.29 | 60001/60001 | 5.6ms | 26.8ms | **62.3ms** | 102.4ms | 112.3ms | **0.00%** | — |
| **C-bisect 2200 (BREAKS)** | 2200 | 1678.97 | 65999/65999 | **419.7ms** | 444.4ms | **485.6ms** | 514.1ms | 1391.3ms | **1.27%** | — |
| C-high 2500 (confirms break) | 2500 | 1874.79 | 74999/74999 | 461.6ms | 481.7ms | 489.1ms | 492.6ms | 504.9ms | 14.84% | — |

Actor pools: 120 (A), 160 (B), 250 (C-ramp), 800 (C-high/C-bisect — sized
up so per-key advisory-lock waits at high rates wouldn't be conflated
with genuine capacity limits).

**Break line used:** p99 > 500ms OR error rate > 1%, whichever crosses
first (a conservative, explicitly-stated operational line, not derived
from any SLA in this project's docs — none exists yet).

- **1800 req/s**: technically still under the line (p99=374.5ms,
  0% errors) but already showing a clearly bimodal, degrading tail
  (p95 jumped ~20x versus the 300–400 req/s levels) — an early-warning
  signature, not a clean pass.
- **2000 req/s**: last genuinely clean level — 0% errors, p99=62.3ms.
- **2200 req/s**: **first level to cross the line** — error rate 1.27%,
  p99=485.6ms, and for the first time real application-level failures,
  not just connection failures (see root cause below).

**Measured ceiling: ~2000–2200 req/s** in this environment, at default
Docker settings, on this host.

### Root cause of the break — NOT the FROST signers

The task's defect policy requires investigating any real `500` before
treating a ceiling as "just capacity." At 2200 req/s, 5 of the 836 errors
were genuine `500 server_error` responses (the rest, 831, were
client-side `error sending request` transport failures). `docker logs
broauth-broauth-server-1` for that window:

```
ERROR axum::serve::listener: accept error: Too many open files (os error 24)
ERROR broauth_server::credential: FROST signing ceremony failed: internal error:
      only 1 of 2 required signers reachable for round1 (2 unreachable)
ERROR broauth_server::credential: FROST signing ceremony failed: internal error:
      signer round2 request failed: error sending request for url (http://signer1:9100/sign/round2)
```

`docker exec broauth-broauth-server-1 sh -c 'ulimit -n'` → **1024** — no
custom `ulimits:` are set for `broauth-server` in `docker-compose.yml`
(`docker inspect ... .HostConfig.Ulimits` → `[]`), so it runs at Docker's
default file-descriptor limit. At ~2000+ req/s open-loop with in-flight
requests each briefly holding an inbound socket plus up to 4 sequential
outbound signer sockets, the container's 1024-fd budget is what actually
runs out — which is *also* why the coordinator's own outbound calls to
its signers started failing ("2 unreachable"): the same process ran out
of file descriptors for outbound connections too, not because the
signers were slow or down.

**This is confirmed directly, not inferred**, by the one metric that
would show it if the signers themselves were the bottleneck:
`signer_latency_seconds` stayed under the 5ms bucket for **99.98%** of
ceremonies throughout the 2200 req/s run (65,157 of 65,168 new samples in
that window), with a mean ceremony cost of ~1.9ms — *faster*, if
anything, than at 28 req/s. The FROST signing subsystem itself never
showed any sign of slowing down, anywhere in this test, at any rate up to
and including the one that broke the coordinator.

**No code defect was found or fixed.** The break is a container
file-descriptor default (an operational/deployment setting, not signing
or locking code), and per this task's own instruction ("if it just
reveals a capacity ceiling with no defect, that's a documented number,
not a fix") it was left as measured, not patched. Raising it
(`ulimits: nofile: <N>` in `docker-compose.yml`) is a one-line,
well-precedented ops change but is out of scope for this report and was
not applied.

---

## 4. Failure mode: one signer down under sustained load

28 req/s sustained for 100s; `broauth-signer2-1` stopped at t=30s
(`docker compose stop signer2`, forcing failover from the default
`signer1+signer2` pair onto `signer1+signer3`), restarted at t=60s.

**Result: zero impact on completion or error rate.**

```
offered=2801 completed=2801
p50=10.9ms p95=80.3ms p99=95.9ms p99.9=136.8ms max=279.6ms
error_rate=0.00% (0 / 2801)
```

Every single request across the full 100s — including the 30s window
with only 2 of 3 signers present and the restart itself — completed
successfully. Latency did rise for the down-window population (the round1
loop's one extra failed attempt against the stopped signer2 before
falling through to signer3 costs real time), visible in the aggregate as
p95/p99/p99.9 well above the ~10ms baseline (individual per-request
timestamps weren't captured, so this is read from the shape of the
aggregate distribution against the known ~30/100 fraction of requests
inside the down window, not a precise per-second timeline — a real
limitation, stated plainly, not rounded up to more precision than the
data supports). Throughput itself never dropped: 28 req/s achieved
throughout, 0 errors, 0 dropped requests.

---

## 5. Inference — clearly separated from fact

Everything above this section is a direct measurement. This section is
judgment, not evidence.

**Does this support 100k users?** For the FROST-signing-throughput
question specifically: **yes, with very wide measured headroom.** The
28 req/s floor and 56 req/s (2x) target both passed cleanly with p99
latency in the 11-13ms range and zero errors — nowhere close to any
observed degradation, which didn't begin until roughly 65x the floor
(1800 req/s) and didn't cross a hard line until roughly 79x the floor
(2200 req/s). The FROST ceremony itself never showed measurable slowdown
at any tested rate, including the rate that broke everything else. A
single signer going down mid-load, at the 100k floor rate, caused no
visible degradation in outcome at all.

**What this does NOT show:** this says nothing about whether 100k *real*
users, with real geographic distribution, real client diversity, and
real signer processes on separate hosts, would see the same numbers — see
UNKNOWN below. It also doesn't mean the deployment is production-ready;
the standing external-audit gate is untouched by this report.

## 6. Explicitly UNKNOWN — not rounded up

- **Multi-hour sustained load.** Every level here ran 30-100s. No test
  here says anything about connection-pool leaks, memory growth, or
  slow-degradation effects that only show up over hours.
- **Multi-host signer latency / real network jitter.** All three signers,
  the coordinator, and the load generator ran on one physical host over
  the docker bridge network — sub-millisecond, near-zero-jitter hops.
  Real production signer processes on separate hosts/AZs, with real WAN
  or cross-AZ latency (and its variance), would add real round-trip time
  to all 4 sequential signer calls per ceremony — this could matter far
  more than anything measured here, and was not tested.
- **The true FROST-only ceiling.** The measured ~2000-2200 req/s ceiling
  is a container file-descriptor default, evidenced directly (§3) to be
  unrelated to signer/ceremony capacity. The FROST subsystem's own real
  ceiling, if the fd limit were raised, is genuinely unmeasured — could
  be higher, is not known to be lower.
- **Rate-limiter policy at 100k scale.** Flagged in §2 — the shipped
  per-IP/per-client/global "cheap" limits are all far too tight for a
  real single-RP 100k-user deployment's refresh floor. Not sized or
  fixed here; a separate, deliberate follow-up.
- **Client diversity effects.** All actors in this test used one shared
  OAuth `client_id` (the realistic single-RP shape) and hit the
  coordinator directly, bypassing `nginx`. A real deployment's proxy
  layer, connection reuse patterns, and multi-RP traffic shape were not
  exercised here.

---

## Report echo block

```
Per-ceremony cost:        4 sequential HTTP round trips (2 rounds x 2-of-3 signers), one
                           shared/pooled reqwest::Client, no per-call TCP/TLS setup.
                           credential.rs frost_sign_ceremony; id_token.rs build_id_token.
Level A (28/s) sustained: PASS  [p99=12.9ms, error=0.00%]
Level B (56/s) sustained: PASS  [p99=11.2ms, error=0.00%]
Measured ceiling:         ~2000-2200 req/s (p99 crosses 500ms / error crosses 1% between
                           these two levels) - root-caused to the broauth-server container's
                           default 1024 fd ulimit, NOT FROST/signer capacity (signer_latency_
                           seconds stayed <5ms for 99.98% of ceremonies even during the break).
Signer-down under load:   CONTINUES [2801/2801 completed, 0 errors, full 100s incl. 30s down
                           + restart; latency rose in the down-window population, no failures]
New defect found:         NONE - the ceiling is an ops/container default, not signing/locking
                           code; per this task's own instruction, documented, not "fixed."
Supports 100k (inference): YES, with wide headroom, for the FROST-throughput question alone -
                           NEEDS-MULTI-HOST-TEST for real signer-network latency/jitter, and a
                           separate rate-limiter-policy pass (see UNKNOWN).
──────────────────────────────────────
This closes ONE unknown. Standing gate: external audit.
RELEASE DECISION: NO-GO — audit + no new blocker from this report (a documented
capacity/ops ceiling, not a defect; rate-limiter-policy-at-100k-scale flagged as a
separate, not-yet-scoped follow-up).
```
