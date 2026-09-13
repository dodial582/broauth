#!/usr/bin/env bash
# Crash each long-running BroAuth process and measure whether the deployment
# heals itself, with no operator.
#
#   scripts/self-healing-drill.sh
#
# Brings the default stack up under its own compose project (no existing data
# is touched), then for each of broauth-server, signer2 and postgres: kills the
# container's main process with SIGKILL from the host PID namespace - what the
# kernel OOM killer does - and times how long until a real login succeeds again.
#
# Why not `docker kill`: Docker treats that as a deliberate stop and never
# applies the restart policy to it (measured: restart count stayed 0). A real
# crash is a process dying on its own, so the signal is delivered from outside
# the container. That needs a privileged helper container with --pid=host.
#
# Requires port 8080 to be free. Stops its containers at the end; volumes are
# kept - remove them with `docker volume rm broauth-heal_<name>` after checking.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PROJECT=broauth-heal
ISSUER="http://localhost:8080"
dc() { docker compose -p "$PROJECT" -f docker-compose.yml "$@"; }
WORK="$(mktemp -d)"

if curl -s -o /dev/null --max-time 2 "$ISSUER/health"; then
    echo "something already answers at $ISSUER - stop it first; this drill will not" >&2
    exit 2
fi

echo "==> starting project $PROJECT"
dc up -d --wait --build >"$WORK/up.log" 2>&1 || { tail -30 "$WORK/up.log" >&2; exit 1; }

cat >"$WORK/login.mjs" <<'JS'
import { createBroauthClient } from "SDK_PATH";
const [action, email, password] = process.argv.slice(2);
const auth = await createBroauthClient({ issuer: process.env.ISSUER });
if (action === "register") await auth.register(email, password);
await auth.login(email, password);
const me = await auth.fetch("/v1/me");
if (!me.ok) throw new Error(`/v1/me answered ${me.status}`);
JS
sed -i "s#SDK_PATH#$ROOT/sdk/broauth-client/dist/index.js#" "$WORK/login.mjs"

EMAIL="heal-$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')@example.com"
PASSWORD="self healing drill password"
ISSUER="$ISSUER" node "$WORK/login.mjs" register "$EMAIL" "$PASSWORD"

# Registration signs a credential through FROST, so it exercises every
# component: the database, the coordinator, and a signing quorum. Login is
# rate limited (5 per 60 s per IP), so recovery is detected with /health and a
# fresh registration, and a single login confirms it at the end.
healed() {
    curl -sf -o /dev/null --max-time 3 "$ISSUER/health" || return 1
    local e="probe-$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')@example.com"
    curl -s -o /dev/null --max-time 5 -X POST "$ISSUER/v1/oidc/register" \
        -H 'content-type: application/json' \
        -d "{\"redirect_uris\":[\"https://heal.example/cb-${e%%@*}\"]}" -w '%{http_code}' | grep -q '^201$'
}

results=()
for service in broauth-server signer2 postgres; do
    container="$(dc ps -q "$service")"
    pid="$(docker inspect -f '{{.State.Pid}}' "$container")"
    before="$(docker inspect -f '{{.RestartCount}}' "$container")"
    start="$(date +%s.%N)"
    docker run --rm --privileged --pid=host alpine:3.20 kill -9 "$pid"
    recovered=null
    for _ in $(seq 1 120); do
        sleep 1
        if [ "$(docker inspect -f '{{.RestartCount}}' "$container")" -gt "$before" ] && healed; then
            recovered="$(python3 -c "import time; print(round(time.time() - $start, 1))")"
            break
        fi
    done
    after="$(docker inspect -f '{{.RestartCount}}' "$container")"
    echo "    $service: restarts $before -> $after, recovered after ${recovered}s"
    results+=("{\"service\": \"$service\", \"restarts\": $((after - before)), \"recovered_after_s\": $recovered}")
done

# A signer restart needs no key material re-entry: it reloads its encrypted
# share from its volume. Wait out the login rate limit window, then log in.
sleep 61
LOGIN_OK=false
ISSUER="$ISSUER" node "$WORK/login.mjs" login "$EMAIL" "$PASSWORD" && LOGIN_OK=true

STATUS=0
python3 - "$LOGIN_OK" "${results[@]}" <<'PY' || STATUS=$?
import json, sys
login_ok = sys.argv[1] == "true"
rows = [json.loads(r) for r in sys.argv[2:]]
print(json.dumps({"crashes": rows, "login_after_all_crashes": login_ok}, indent=2))
ok = login_ok and all(r["restarts"] >= 1 and r["recovered_after_s"] is not None for r in rows)
sys.exit(0 if ok else 1)
PY
echo "==> stopping $PROJECT (volumes kept); work dir $WORK"
dc stop >/dev/null 2>&1
exit "$STATUS"
