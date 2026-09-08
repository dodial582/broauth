#!/usr/bin/env bash
# The verifier drills that CANNOT be unit tests, in one command.
#
#   ./scripts/run-verifier-drills.sh
#
# What this is for
# ----------------
# `scripts/check-verifier-tests.sh` covers everything testable against a stub
# issuer in-process, and CI runs it on every push. What is left needs a real
# BroAuth, a real database, real OPAQUE logins and real wall-clock behaviour:
# revocation actually propagating, a refresh actually superseding a session,
# an issuer actually going away, and one resource server's fallback actually
# shedding another's traffic. Those are not deterministic in CI and are not
# forced into it.
#
# They are also the drills that found most of the defects, so they must not
# require reconstructing the setup from a commit message. This is the
# pre-release check for anyone who touches examples/protected-api/.
#
# It brings up what it needs, runs every stack drill, and prints one
# pass/fail line per guarantee. It leaves the stack running.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

EX=examples/protected-api
WORK="$(mktemp -d)"
FEED_TOKEN="${BROAUTH_REVOCATION_FEED_TOKEN:-drill-feed-secret-$(head -c8 /dev/urandom | base64 | tr -d '/+=')}"
POOL="$WORK/pool.json"
results=()
pids=()

cleanup() {
    for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
    rm -rf "$WORK"
}
trap cleanup EXIT

record() { # record <name> <0|1>
    if [ "$2" = "0" ]; then results+=("PASS  $1"); else results+=("FAIL  $1"); fi
}

start_rs() { # start_rs <port> <cached:yes|no> [extra env...]
    local port="$1"; shift
    local cached="$1"; shift
    if [ "$cached" = "yes" ]; then
        env API_PORT="$port" API_BASE_URL="http://localhost:$port" \
            BROAUTH_REVOCATION_FEED_TOKEN="$FEED_TOKEN" "$@" \
            node "$EX/server.mjs" >"$WORK/rs-$port.log" 2>&1 &
    else
        env API_PORT="$port" API_BASE_URL="http://localhost:$port" "$@" \
            node "$EX/server.mjs" >"$WORK/rs-$port.log" 2>&1 &
    fi
    pids+=("$!")
    for _ in $(seq 1 50); do
        curl -sf -o /dev/null "http://localhost:$port/health" && return 0
        sleep 0.2
    done
    echo "resource server on :$port never became healthy" >&2
    cat "$WORK/rs-$port.log" >&2
    return 1
}

stop_rs() { pkill -f "$EX/server.mjs" 2>/dev/null || true; sleep 1; }

# LOGIN_RATE_LIMIT is 5 per 60s per path per IP, and several drills mint their
# own session. Without waiting for the fixed window to roll over, the second
# drill onwards gets 429 at register/start and produces no output at all -
# which looks like a failing guarantee rather than a throttled harness.
wait_for_login_budget() {
    local wait=$(( 62 - ($(date +%s) % 60) ))
    echo "    (waiting ${wait}s for the login rate-limit window)"
    sleep "$wait"
}

# Drills print human-readable lines before their JSON object, and inline
# `python3 -c` quoting cannot survive nested f-strings. Extract the JSON from
# a file and evaluate one check expression against it.
check() { # check <file> <python-expr over `d`> <python-format-string>
    python3 - "$1" "$2" "$3" <<'PYCHECK'
import json, sys
raw = open(sys.argv[1]).read()
start = raw.find("{")
if start < 0:
    print("    no JSON in drill output"); sys.exit(1)
try:
    d = json.loads(raw[start:])
except Exception as e:
    print(f"    drill output was not JSON: {e}"); sys.exit(1)
print("    " + eval(sys.argv[3], {"d": d}))
sys.exit(0 if eval(sys.argv[2], {"d": d}) else 1)
PYCHECK
}


echo "==> Bringing up BroAuth with the revocation feed enabled"
# --build, not a cached image: this is a pre-release check of the CURRENT
# source, and a stale image silently tests something else. It also fails
# loudly rather than mysteriously when migrations have moved on - a cached
# image missing a migration the database has already applied aborts at
# startup with "previously applied but is missing in the resolved
# migrations", which is what happens if you drop this flag.
cat > "$WORK/compose.drills.yml" <<YML
services:
  broauth-server:
    environment:
      BROAUTH_REVOCATION_FEED_TOKEN: "$FEED_TOKEN"
YML
if ! docker compose -f docker-compose.yml -f "$WORK/compose.drills.yml" \
        up -d --wait --build >"$WORK/compose.log" 2>&1; then
    echo "docker compose up failed:" >&2
    tail -20 "$WORK/compose.log" >&2
    docker compose logs --tail 20 broauth-server >&2 2>/dev/null || true
    exit 1
fi
curl -sf -o /dev/null http://localhost:8080/health || { echo "issuer unhealthy" >&2; exit 1; }
echo "    issuer healthy, feed enabled"

echo "==> Minting a session pool (paced under LOGIN_RATE_LIMIT, ~1 min)"
node "$EX/load-drill.mjs" mint 5 "$POOL" >/dev/null 2>&1 \
    || { echo "could not mint sessions" >&2; exit 1; }

# ---------------------------------------------------------------------------
echo "==> 1/5 uncached revocation is immediate"
wait_for_login_budget
stop_rs; start_rs 4000 no || exit 1
node "$EX/revocation-lag-drill.mjs" "uncached" >"$WORK/d1.json" 2>/dev/null
check "$WORK/d1.json" \
  "d['requests_accepted_after_revocation'] == 0" \
  "f\"lag {d['observed_lag_ms']}ms, {d['requests_accepted_after_revocation']} accepted after revoke\""
record "uncached revocation is immediate (0 requests accepted after revoke)" $?

# ---------------------------------------------------------------------------
echo "==> 2/5 cached revocation is bounded by the poll interval"
wait_for_login_budget
stop_rs; start_rs 4000 yes BROAUTH_FEED_POLL_MS=2000 || exit 1
node "$EX/revocation-lag-drill.mjs" "cached" >"$WORK/d2.json" 2>/dev/null
check "$WORK/d2.json" \
  "d['observed_lag_ms'] < 6000" \
  "f\"lag {d['observed_lag_ms']}ms against a 2000ms poll interval\""
record "cached revocation lands within the poll interval" $?

# ---------------------------------------------------------------------------
echo "==> 3/5 a refresh-superseded token is refused via the feed alone"
wait_for_login_budget
stop_rs
start_rs 4000 yes BROAUTH_FEED_POLL_MS=2000 BROAUTH_CACHE_MAX_AGE_MS=Infinity || exit 1
node "$EX/refresh-supersession-drill.mjs" >"$WORK/d3.json" 2>/dev/null
check "$WORK/d3.json" \
  "d['observed_lag_ms'] < 15000 and d['new_token_still_works'] == 200" \
  "f\"refused after {d['observed_lag_ms']}ms with the age cap DISABLED\""
record "refresh supersession reaches a cached RS through the feed" $?

# ---------------------------------------------------------------------------
echo "==> 4/5 an issuer outage returns 503, not 401 or 500"
# BROAUTH_STALE_IF_ERROR_MS is deliberately short here. At the shipped 60s
# default a 30s outage is survived entirely from cache - which is the point of
# stale-if-error and is measured separately - so a drill using the default
# would never reach the refusal path this check exists to test.
stop_rs
start_rs 4000 yes BROAUTH_FEED_POLL_MS=2000 BROAUTH_STALE_IF_ERROR_MS=4000 || exit 1
node "$EX/outage-drill.mjs" run issuer-down "$POOL" >"$WORK/d4.json" 2>/dev/null
check "$WORK/d4.json" \
  "d['first_non_200_status'] == 503" \
  "f\"served {d['seconds_served_from_cache_after_outage']}s from cache, then {d['first_non_200_status']}; recovery {d['recovery_seconds']}s\""
record "issuer outage surfaces as 503 (never 401, never 500)" $?

# ---------------------------------------------------------------------------
echo "==> 5/5 a feed outage at one RS does not shed another's traffic"
stop_rs
node "$EX/outage-drill.mjs" proxy >"$WORK/proxy.log" 2>&1 &
pids+=("$!")
sleep 1
start_rs 4000 yes BROAUTH_ISSUER=http://localhost:8081 BROAUTH_FEED_POLL_MS=2000 || exit 1
start_rs 4001 no || exit 1
RPS_A=200 RPS_B=20 node "$EX/cascade-drill.mjs" "$POOL" >"$WORK/d5.json" 2>/dev/null
check "$WORK/d5.json" \
  "d['RS-B']['pct_200']['outage'] == 100 and d['RS-A introspections/s during outage'] < 160" \
  "f\"RS-A {d['RS-A']['pct_200']['outage']}% RS-B {d['RS-B']['pct_200']['outage']}% during the outage; fallback held to {d['RS-A introspections/s during outage']} introspections/s\""
record "a feed outage does not cascade to an untouched resource server" $?

# ---------------------------------------------------------------------------
stop_rs
echo
echo "================ verifier stack drills ================"
fail=0
for r in "${results[@]}"; do
    echo "  $r"
    case "$r" in FAIL*) fail=1 ;; esac
done
echo "======================================================="
[ "$fail" = "0" ] && echo "All stack drills passed." || echo "One or more stack drills FAILED." >&2
exit "$fail"
