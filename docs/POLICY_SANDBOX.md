# Wasm Authorization Policy — Sandbox and Integration

Authorization decisions run as **untrusted WebAssembly** in a sandbox
(`crates/broauth-policy-host`), separated from the cryptographic core. This
document records what is actually enforced and the live evidence for it.

## The split, stated precisely

This layer is **authorization**, added on top of authentication. It does **not**
replace `dpop::AuthenticatedSession`, and must never be changed to:

| Concern | Where it runs | What it establishes |
|---|---|---|
| Authentication | Rust core (`dpop.rs`) | DPoP proof validity, `jti` replay rejection, session lookup by presented token, `jkt`/`ath` binding |
| Authorization | Wasm sandbox | whether that already-identified caller may perform this action |

A policy only ever sees facts the core has already proven. It cannot assert
identity and cannot elevate a claim it was handed. `PolicyContext.authenticated`
is `true` by construction, because an `AuthenticatedSession` cannot be extracted
otherwise.

> Reading the phase-2 brief as "replace the Rust extractor with a Wasm policy"
> would have deleted DPoP verification, replay protection and session binding —
> a critical vulnerability. The gate was added alongside the extractor instead.

## What the sandbox denies the guest

| Property | Mechanism | Evidence |
|---|---|---|
| No WASI, no host calls | empty `Linker` — any import fails instantiation | `sandbox_tests.rs`; compiled default policy has **no import section at all** |
| No network / filesystem | follows from the above: no host function exists | same |
| Memory bounded | `StoreLimits`, **10 MB** | a module declaring ~64 MB is refused |
| Execution bounded | epoch interruption, **50 ms** wall clock, watchdog thread | measured **50.86 ms** for a non-terminating guest |
| Fail-closed | every failure → `PolicyDecision::deny` | trap, timeout, OOM, lying length, missing ABI, bad module all deny |
| No cross-request state | fresh `Store` per evaluation | 50 alternating decisions stay independent |

Compiled **once at startup**, never per request.

## Wasmtime version and advisory status

`crates/broauth-policy-host/Cargo.toml` declares `wasmtime = "48"`; `Cargo.lock`
resolves **48.0.4** (as of 2026-10-06). The repository deliberately states no
point version anywhere else - the lockfile is the single source of truth, so a
document cannot drift from what is built.

48.0.4 is the lowest release clearing all five advisories that have applied to
this dependency:

| Advisory | Subject | Cleared by |
|---|---|---|
| RUSTSEC-2026-0315 | `call_ref`/exception `catch` can drop fuel accounting | 48.0.3 |
| RUSTSEC-2026-0316 | dynamic record lifting allocates past the hostcall fuel limit | 48.0.3 |
| RUSTSEC-2026-0325 | mis-typed Wasm **tag imports** can corrupt the GC heap | 48.0.4 |
| RUSTSEC-2026-0326 | rooting for GC values live across `try_call` may be missing | 48.0.4 |
| RUSTSEC-2026-0327 | component async-lifted callback result count unvalidated → native stack overflow | 48.0.4 |

**None of the five was reachable as this host configures Wasmtime**, which
decided urgency, not whether to patch - we patch regardless:

* **-0315 and -0316** concern **fuel accounting**, and this host never enables
  fuel. `Config` sets only `epoch_interruption(true)` and
  `wasm_threads(false)`; `consume_fuel` appears nowhere in the crate.
* **-0325** needs a **tag import**. The `Linker` is empty and any import fails
  instantiation, so there is no host-provided definition to mis-type.
* **-0326** needs the host to call **`try_call`**. This crate calls
  `TypedFunc::call` exactly twice (`alloc`, `policy_evaluate`); `try_call`
  appears nowhere.
* **-0327** needs the **component model with async lifting**. This is the core
  `Module`/`Linker` API - no `Component`, no async, anywhere in the crate.

Note that `wasm_gc` and `wasm_exceptions` ARE enabled, because Wasmtime 48
documents both as `true` by default and this host does not turn them off. The
three GC/component advisories are unreachable because of the empty linker and
the call shape, not because those proposals are disabled.

The bounds above are unchanged by the upgrade: no WASI, 10 MiB linear memory,
one memory, 50 ms epoch deadline with a watchdog, 64 KiB decision cap, and the
only Wasm ever compiled is the operator's own file read from
`POLICY_WASM_PATH` at startup.

## Configuration

`POLICY_WASM_PATH` — path to the policy module.

* **Set and loadable** → policy enforced.
* **Set and unloadable** → the process **refuses to start**. It will not come up
  without an authorization layer a deployment explicitly asked for.
* **Unset** → no policy layer; every authenticated caller is authorized by the
  core alone, which is the behaviour of every release before this existed. A
  **warning is logged at startup** so this can never be true unnoticed.

Enable with `docker-compose.policy.yml`, which mounts the module **read-only** —
a running container must not be able to rewrite its own authorization policy.
It is an override rather than part of the base stack precisely because startup
is fail-closed: a base stack pointing at a build artifact would refuse to boot
for anyone who had not built the guest policy first.

## Live end-to-end falsification drill

Full stack: nginx (real TLS) → `broauth-server` → Postgres + 3 FROST signers.
Real DPoP-bound access token from a real OPAQUE login. 10 requests per phase.

| Phase | Policy | Status | Latency min/med/max |
|---|---|---|---|
| **A** | default (allow authenticated) | **200 × 10** | 4.7 / **6.9** / 13.8 ms |
| **B** | hostile `loop {}` (88-byte module) | **403 × 10** | 56.9 / **58.8** / 73.0 ms |
| **C** | default restored | **200 × 5** | 8.0 / **8.1** / 32.4 ms |

Phase B response body:

```json
{"error_code":"policy_denied",
 "message":"authorization policy denied this request",
 "reason":"policy exceeded the 50ms execution limit"}
```

Phase B median of 58.8 ms is the 50 ms policy budget plus ~9 ms of TLS, proxy
and application stack — consistent with the bound, not merely "eventually".
No request hung, none returned 5xx, and **none returned 200**.

### A hostile policy does not stall unrelated traffic

While 32 concurrent requests were each burning the full 50 ms budget,
`GET /health` answered in **4.7–5.9 ms**. Policy evaluation runs on
`tokio::task::spawn_blocking`, so a policy consuming its whole budget — which a
hostile one always will — cannot occupy an async worker and degrade the rest of
the server.

### Reproducing

```sh
cargo build --release --target wasm32-unknown-unknown \
  --manifest-path crates/policies/default-policy/Cargo.toml
mkdir -p .policy-live && cp crates/policies/default-policy/target/\
wasm32-unknown-unknown/release/default_policy.wasm .policy-live/policy.wasm
docker compose -f docker-compose.yml -f docker-compose.proxy.yml \
  -f docker-compose.policy.yml up -d --wait

BROAUTH_DRILL_BASE=https://localhost:8443 BROAUTH_DRILL_FILE=/tmp/p.json \
  cargo test --test operability_drills -- --ignored --exact drill_seed
python3 tests/e2e-browser/policy_drill.py /tmp/p.json "PHASE A" 10

wat2wasm hostile.wat -o .policy-live/policy.wasm   # loop {}
docker compose ... up -d --force-recreate broauth-server --wait
python3 tests/e2e-browser/policy_drill.py /tmp/p.json "PHASE B" 10
```

## Deployed-default drill — both directions, all three call sites

Run 2026-09-07 against the deployed release image
`sha256:8e8db6e962cf3e72a372d60905dd4cd9a3413028fd0e7ad966a87584bd6ddc4c`,
with the policy swapped and the coordinator restarted between each
configuration. Fifteen results, each an HTTP status from a real
DPoP-authenticated request; every denial carries a `policy_reason` log line
under the same `request_id` the caller was handed.

**OFF — `POLICY_WASM_PATH` unset (the shipped default)**

| Call site | Status |
|---|---|
| `GET /v1/me` | 200 |
| `POST /v1/token/revoke` | 204 |
| `DELETE /v1/me` | 202 |

The layer executes and returns allow immediately. Startup logs
`POLICY_WASM_PATH is not set - running with NO Wasm authorization policy`.

**ON, policy allows** (the default guest policy, 89,150 bytes)

| Call site | Status |
|---|---|
| `GET /v1/me` | 200 |
| `POST /v1/token/revoke` | 204 |
| `DELETE /v1/me` | 202 |

**ON, policy denies** — `403`, not `500`, with the policy's own reason
surfaced to the caller as `error_code: policy_denied`:

| Call site | Status | `policy_reason` |
|---|---|---|
| `GET /v1/me` | **403** | denied by the drill policy |
| `POST /v1/token/revoke` | **403** | denied by the drill policy |
| `DELETE /v1/me` | **403** | denied by the drill policy |

**ON, hostile guests** — the three from the falsification suite, loaded as the
live policy rather than exercised only in-process. Every one denies on every
call site, the reason distinguishes *why*, and the host survives: `/health`
200, container restart count 0, process still running after each.

| Guest | Call sites | `policy_reason` |
|---|---|---|
| infinite loop | **403 × 3** | policy exceeded the 50ms execution limit |
| memory hog (1000 pages) | **403 × 3** | policy trapped or exceeded a resource limit: memory minimum size of 1000 pages exceeds memory limits |
| WASI import (`fd_write`) | **403 × 3** | policy trapped or exceeded a resource limit: unknown import: `wasi_snapshot_preview1::fd_write` has not been defined |

Nothing here required the denial path to distinguish "denied" from "broke":
the host collapses every guest failure into a denial, which is why a
non-terminating guest and a policy that simply says no produce the same HTTP
outcome and differ only in the log line.

**Why the off-by-default is defensible.** Because the three gated routes are
authorized without this layer — verified, not assumed. With the policy off,
each returns **401** to an unauthenticated caller and to a garbage DPoP token.
The layer is additive. A future call site that relied on it alone would
silently permit everything in the default deployment; see the caveat in
`docs/RUNBOOK.md`.

## Guest-authored output is treated as untrusted

A denial reason comes from untrusted Wasm. It is logged in full server-side for
operators, but **truncated to 200 chars and stripped to printable ASCII** before
being returned to a client. The `reason` field is diagnostic only; `allow` is
the sole field the core acts on.

Returning any guest-authored text to a caller is a deliberate trade — it aids
debugging at the cost of disclosing something about policy internals. A
deployment that considers that unacceptable should drop the field in
`error.rs::into_response` and rely on the server-side log alone.

## Scope and limits

* The gate is on `/v1/me` (GET, DELETE) and `/v1/token/revoke`. **Other
  authenticated endpoints are not yet gated** — extending it is mechanical but
  is not claimed here.
* `PolicyContext.claims` is currently sent **empty**; the core does not yet
  project session claims into it. A policy that tries to authorize on claims has
  nothing to read today.
* The 50 ms bound is wall-clock and therefore depends on the OS scheduler. The
  measured overshoot is sub-millisecond under normal load; behaviour under
  extreme host contention is **not** characterised.
* The sandbox is validated by adversarial testing, not formal proof. It inherits
  wasmtime's own isolation guarantees, which are a separate trust assumption
  that has not been independently verified here.
