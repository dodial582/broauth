#!/usr/bin/env bash
# Kill the database primary under live write traffic, and measure what BroAuth
# does about it.
#
#   scripts/pg-ha-failover-drill.sh ha       # docker-compose.pg-ha.yml
#   scripts/pg-ha-failover-drill.sh single   # docker-compose.yml alone
#
# A published-image drill requires BROAUTH_RELEASE_SET_REF, exact source,
# channel/version and valid dedicated HA evidence. It verifies the signed OCI
# record before startup and uses only its immutable digests with --no-build.
# BROAUTH_RELEASE_OVERRIDE is restricted to the hosted dedicated qualification job.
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
WORK="$(mktemp -d)"
if [ -n "${BROAUTH_RELEASE_OVERRIDE:-}" ]; then
    # Release evidence mode: the verified complete set supplies exact digests,
    # never an image alias; only a fresh hosted-runner project may be mutated.
    [ "${GITHUB_ACTIONS:-}" = true ] && [ "${GITHUB_EVENT_NAME:-}" = workflow_dispatch ] \
      && [ "${GITHUB_REF:-}" = refs/heads/main ] && [ "${GITHUB_REPOSITORY:-}" = dodial582/broauth ] \
      && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || exit 2
    [ "$MODE" = ha ] && [ -z "${BROAUTH_VERSION:-}" ] || exit 2
    PROJECT="${BROAUTH_DRILL_PROJECT:?isolated release project required}"
    [[ "$PROJECT" =~ ^broauth-release-ha-[0-9]+-[0-9]+-(amd64|arm64)$ ]] || exit 2
    [ -z "$(docker ps -a --filter "label=com.docker.compose.project=$PROJECT" --quiet)" ] || exit 2
    FILES+=(-f "$BROAUTH_RELEASE_OVERRIDE")
    UP_ARGS=(--no-build)
elif [ -n "${BROAUTH_RELEASE_SET_REF:-}" ]; then
    [ "$MODE" = ha ] || { echo 'qualified release-set drill requires HA mode' >&2; exit 2; }
    python3 scripts/release_set.py verify --reference "$BROAUTH_RELEASE_SET_REF" \
      --source "${BROAUTH_RELEASE_SOURCE:?exact source SHA required}" \
      --channel "${BROAUTH_RELEASE_CHANNEL:?version required for HA deployment}" \
      --version "${BROAUTH_RELEASE_VERSION:?semantic version required}" \
      --ha-deployment --compose-output "$WORK/verified-release.yml" --output "$WORK/release-set.json" || exit $?
    FILES+=(-f "$WORK/verified-release.yml")
    UP_ARGS=(--no-build)
    PROJECT="$PROJECT-release"
elif [ -n "${BROAUTH_VERSION:-}" ]; then
    echo 'Tag-only release drilling is disabled; require a verified signed OCI release-set.' >&2
    exit 2
fi
dc() { docker compose -p "$PROJECT" "${FILES[@]}" "$@"; }

if curl -s -o /dev/null --max-time 2 "$ISSUER/health"; then
    echo "something already answers at $ISSUER - stop it first; this drill will not" >&2
    exit 2
fi

echo "==> [$MODE] starting project $PROJECT (${BROAUTH_VERSION:+published images $BROAUTH_VERSION}${BROAUTH_VERSION:-local build})"
dc up -d --wait "${UP_ARGS[@]}" >"$WORK/up.log" 2>&1 || { cat "$WORK/up.log" >&2; exit 1; }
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

HEALTHY_REPLICAS=0
if [ "$MODE" = ha ]; then
    for n in pg1 pg2 pg3; do
        if dc exec -T "$n" python3 -c \
          "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8008/replica', timeout=2)" >/dev/null 2>&1; then
            HEALTHY_REPLICAS=$((HEALTHY_REPLICAS + 1))
        fi
    done
    [ "$HEALTHY_REPLICAS" = 2 ] || { echo 'two healthy replicas required before failure' >&2; exit 1; }
fi

cat >"$WORK/auth-probe.mjs" <<'JS'
import { appendFileSync } from 'node:fs';
import { createBroauthClient } from 'SDK_PATH';
const [email,password,out,seconds] = process.argv.slice(2);
const end = Date.now() + Number(seconds)*1000;
const auth=await createBroauthClient({issuer:process.env.ISSUER,
  fetch:(url,options)=>fetch(url,{...options,signal:AbortSignal.timeout(5000)})});
await auth.login(email,password);
while (Date.now()<end) {
  const t=Date.now()/1000;
  try {
    const me=await auth.fetch('/v1/me');
    appendFileSync(out,`${t} ${me.ok?'ok':'fail'} ${me.status}\n`);
  } catch (error) { appendFileSync(out,`${t} fail ${error.name}\n`); }
  await new Promise(resolve=>setTimeout(resolve,1000));
}
JS
sed -i "s#SDK_PATH#$ROOT/sdk/broauth-client/dist/index.js#" "$WORK/auth-probe.mjs"
ISSUER="$ISSUER" node "$WORK/auth-probe.mjs" "$EMAIL" "$PASSWORD" "$WORK/auth.log" "$OBSERVE_S" &
AUTH_PID=$!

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
wait "$AUTH_PID"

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
python3 - "$WORK/probe.log" "$KILL_AT" "$PRESENT" "$LOGIN_AFTER" "$REJOINED" "$MODE" "$VICTIM" "$HEALTHY_REPLICAS" "$WORK/auth.log" "${BROAUTH_DRILL_RESULT:-}" "$SQL_NODE" <<'PY' || STATUS=$?
import json, sys, pathlib
log, kill_at, present, login_after, rejoined, mode, victim, replicas, auth_log, result_path, sql_node = sys.argv[1:]
kill_at = float(kill_at)
rows = [l.split() for l in open(log) if l.strip()]
acks = [float(r[0]) for r in rows if r[1] == "ack"]
after = [t for t in acks if t > kill_at]
fails = [r for r in rows if r[1] == "fail"]
auth_rows = [l.split() for l in open(auth_log) if l.strip()]
auth_before = sum(r[1]=='ok' and float(r[0])<kill_at for r in auth_rows)
auth_after = sum(r[1]=='ok' and float(r[0])>kill_at for r in auth_rows)
result = {
    "mode": mode,
    "killed": victim,
    "new_primary": sql_node,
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
    "healthy_replicas_before": int(replicas),
    "auth_success_before": auth_before,
    "auth_success_after": auth_after,
    "auth_failures_observed": sum(r[1]=='fail' for r in auth_rows),
    "auth_failure_kinds": sorted({r[2] for r in auth_rows if r[1]=='fail'}),
}
print(json.dumps(result, indent=2))
ok = (result["recovered_after_s"] is not None and result["lost"] == 0
      and result["acked_before_kill"] > 0 and result["acked_after_kill"] > 0
      and auth_before > 0 and auth_after > 0
      and result["login_after"] and result["rejoined_as_replica"] is not False
      and (mode != 'ha' or result['healthy_replicas_before'] == 2 and result['new_primary'] != victim))
result['native_exit'] = 0 if ok else 1
if result_path: pathlib.Path(result_path).write_text(json.dumps(result,sort_keys=True)+'\n')
sys.exit(0 if ok else 1)
PY
[ -f "$WORK/cluster.txt" ] && cat "$WORK/cluster.txt"
echo "==> stopping $PROJECT (containers stopped, volumes kept); work dir $WORK"
dc stop >/dev/null 2>&1
exit "$STATUS"
