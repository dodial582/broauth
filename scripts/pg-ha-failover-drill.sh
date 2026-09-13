#!/usr/bin/env bash
# Kill the database primary under live write traffic, and measure what BroAuth
# does about it.
#
#   scripts/pg-ha-failover-drill.sh ha       # docker-compose.pg-ha.yml
#   scripts/pg-ha-failover-drill.sh single   # docker-compose.yml alone
#
# With BROAUTH_VERSION set, it runs the PUBLISHED release images instead of
# building: docker-compose.release.yml for the BroAuth services, the released
# broauth-patroni image for the database nodes (BROAUTH_PATRONI_IMAGE, derived
# from BROAUTH_REGISTRY and BROAUTH_VERSION unless given), and `up --no-build`.
#
# Brings the stack up under its own compose project (so no existing data is
# touched), creates a user, then writes continuously - one OAuth client
# registration per PROBE_MS - and SIGKILLs the Postgres primary part-way. It
# reports:
#
#   recovered_after_s  first acknowledged write after the kill (null = never)
#   acked / lost       acknowledged writes, and how many are missing afterwards
#   login_after        the pre-existing user can still log in
#   rejoined           (ha) the killed node came back as a replica
#
# `single` is the control: the only Postgres dies, and nothing brings it back.
# `ha` passes when writes resume automatically, no acknowledged write is lost,
# the user logs in, and the old primary rejoins.
#
# Requires port 8080 to be free: it refuses to run if anything answers there,
# rather than stopping someone else's stack. It leaves its containers stopped
# and its volumes in place; remove them with
#   docker compose -p <project> -f ... down        (containers)
#   docker volume rm <project>_<volume> ...        (after checking the names)
set -euo pipefail

MODE="${1:?usage: $0 ha|single}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
ISSUER="http://localhost:8080"
PROBE_MS="${PROBE_MS:-1000}"
OBSERVE_S="${OBSERVE_S:-90}"

case "$MODE" in
    ha)     PROJECT=broauth-pgha; FILES=(-f docker-compose.yml -f docker-compose.pg-ha.yml) ;;
    single) PROJECT=broauth-spof; FILES=(-f docker-compose.yml) ;;
    *)      echo "usage: $0 ha|single" >&2; exit 2 ;;
esac
UP_ARGS=(--build)
if [ -n "${BROAUTH_VERSION:-}" ]; then
    FILES+=(-f docker-compose.release.yml)
    export BROAUTH_PATRONI_IMAGE="${BROAUTH_PATRONI_IMAGE:-${BROAUTH_REGISTRY:-ghcr.io/dodialfayed583-source}/broauth-patroni:$BROAUTH_VERSION}"
    UP_ARGS=(--no-build)
    PROJECT="$PROJECT-release"
fi
dc() { docker compose -p "$PROJECT" "${FILES[@]}" "$@"; }
WORK="$(mktemp -d)"

if curl -s -o /dev/null --max-time 2 "$ISSUER/health"; then
    echo "something already answers at $ISSUER - stop it first; this drill will not" >&2
    exit 2
fi

echo "==> [$MODE] starting project $PROJECT (${BROAUTH_VERSION:+published images $BROAUTH_VERSION}${BROAUTH_VERSION:-local build})"
dc up -d --wait "${UP_ARGS[@]}" >"$WORK/up.log" 2>&1 || { tail -30 "$WORK/up.log" >&2; exit 1; }
for _ in $(seq 1 60); do curl -sf -o /dev/null "$ISSUER/health" && break; sleep 1; done
curl -sf -o /dev/null "$ISSUER/health" || { echo "issuer never became healthy" >&2; exit 1; }

cat >"$WORK/user.mjs" <<'JS'
import { createBroauthClient } from "SDK_PATH";
const [action, email, password] = process.argv.slice(2);
const auth = await createBroauthClient({ issuer: process.env.ISSUER });
if (action === "register") await auth.register(email, password);
await auth.login(email, password);
const me = await auth.fetch("/v1/me");
if (!me.ok) throw new Error(`/v1/me answered ${me.status}`);
console.log("ok");
JS
sed -i "s#SDK_PATH#$ROOT/sdk/broauth-client/dist/index.js#" "$WORK/user.mjs"

cat >"$WORK/probe.mjs" <<'JS'
import { appendFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
const [issuer, out, intervalMs, seconds] = process.argv.slice(2);
const end = Date.now() + Number(seconds) * 1000;
while (Date.now() < end) {
  const t = Date.now() / 1000;
  try {
    const r = await fetch(`${issuer}/v1/oidc/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        redirect_uris: [`https://drill.example/cb-${randomBytes(8).toString("hex")}`],
        client_name: "pg-ha-drill",
      }),
      signal: AbortSignal.timeout(5000),
    });
    if (r.ok) appendFileSync(out, `${t} ack ${(await r.json()).client_id}\n`);
    else appendFileSync(out, `${t} fail ${r.status}\n`);
  } catch (e) {
    appendFileSync(out, `${t} fail ${e.name}\n`);
  }
  await new Promise((res) => setTimeout(res, Number(intervalMs)));
}
JS

EMAIL="drill-$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')@example.com"
PASSWORD="failover drill password"
ISSUER="$ISSUER" node "$WORK/user.mjs" register "$EMAIL" "$PASSWORD" >/dev/null

primary_node() { # prints the pg node whose Patroni REST API answers 200 on /primary
    for n in pg1 pg2 pg3; do
        if dc exec -T "$n" python3 -c \
            "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8008/primary', timeout=2)" \
            >/dev/null 2>&1; then
            echo "$n"; return 0
        fi
    done
    return 1
}

node "$WORK/probe.mjs" "$ISSUER" "$WORK/probe.log" "$PROBE_MS" "$OBSERVE_S" &
PROBE_PID=$!
sleep 10

if [ "$MODE" = ha ]; then VICTIM="$(primary_node)"; else VICTIM=postgres; fi
KILL_AT="$(date +%s.%N)"
echo "==> killing $VICTIM (SIGKILL) at $KILL_AT"
dc kill -s KILL "$VICTIM" >/dev/null 2>&1

wait "$PROBE_PID"

# Count what the database holds of every write it acknowledged. In `single`
# mode the only way to look is to restart the database by hand.
if [ "$MODE" = single ]; then
    dc start postgres >/dev/null 2>&1
    for _ in $(seq 1 30); do dc exec -T postgres pg_isready -U broauth >/dev/null 2>&1 && break; sleep 1; done
    SQL_NODE=postgres; SQL_USER=broauth
else
    SQL_NODE=""
    for _ in $(seq 1 30); do SQL_NODE="$(primary_node || true)"; [ -n "$SQL_NODE" ] && break; sleep 1; done
    SQL_USER=postgres
fi
awk '$2=="ack"{print $3}' "$WORK/probe.log" >"$WORK/acked.txt"
ARRAY="$(python3 -c "import sys; print('{' + ','.join(l.strip() for l in open(sys.argv[1]) if l.strip()) + '}')" "$WORK/acked.txt")"
PRESENT="$(dc exec -T "$SQL_NODE" psql -U "$SQL_USER" -d broauth -tAc \
    "SELECT count(*) FROM oauth_clients WHERE client_id = ANY('$ARRAY'::text[])" 2>/dev/null | tr -d '[:space:]')"

LOGIN_AFTER=false
ISSUER="$ISSUER" node "$WORK/user.mjs" login "$EMAIL" "$PASSWORD" >/dev/null 2>&1 && LOGIN_AFTER=true

REJOINED=null
if [ "$MODE" = ha ]; then
    REJOINED=false
    dc start "$VICTIM" >/dev/null 2>&1 || true
    for _ in $(seq 1 90); do
        if dc exec -T "$VICTIM" python3 -c \
            "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8008/replica', timeout=2)" \
            >/dev/null 2>&1; then REJOINED=true; break; fi
        sleep 1
    done
    dc exec -T "$SQL_NODE" patronictl -c /etc/patroni/patroni.yml list >"$WORK/cluster.txt" 2>&1 || true
fi

# A failing verdict must still reach the cleanup below, so its status is
# captured rather than left to `set -e`.
STATUS=0
python3 - "$WORK/probe.log" "$KILL_AT" "$PRESENT" "$LOGIN_AFTER" "$REJOINED" "$MODE" "$VICTIM" <<'PY' || STATUS=$?
import json, sys
log, kill_at, present, login_after, rejoined, mode, victim = sys.argv[1:]
kill_at = float(kill_at)
rows = [l.split() for l in open(log) if l.strip()]
acks = [float(r[0]) for r in rows if r[1] == "ack"]
after = [t for t in acks if t > kill_at]
fails = [r for r in rows if r[1] == "fail"]
result = {
    "mode": mode,
    "killed": victim,
    "acked": len(acks),
    "acked_before_kill": len(acks) - len(after),
    "acked_after_kill": len(after),
    "failed_requests": len(fails),
    "failure_kinds": sorted({r[2] for r in fails}),
    "recovered_after_s": round(after[0] - kill_at, 1) if after else None,
    "present_in_db": int(present) if present.isdigit() else None,
    "lost": (len(acks) - int(present)) if present.isdigit() else None,
    "login_after": login_after == "true",
    "rejoined_as_replica": None if rejoined == "null" else rejoined == "true",
}
print(json.dumps(result, indent=2))
ok = (result["recovered_after_s"] is not None and result["lost"] == 0
      and result["login_after"] and result["rejoined_as_replica"] is not False)
sys.exit(0 if ok else 1)
PY
[ -f "$WORK/cluster.txt" ] && cat "$WORK/cluster.txt"
echo "==> stopping $PROJECT (containers stopped, volumes kept); work dir $WORK"
dc stop >/dev/null 2>&1
exit "$STATUS"
