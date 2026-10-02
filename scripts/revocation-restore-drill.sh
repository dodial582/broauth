#!/usr/bin/env bash
# Prove, on a disposable stack, the two properties the revocation feed exists
# for - and that a deployment missing its generation file fails closed.
#
#   BROAUTH_DRILL_PROJECT=broauth-revdrill scripts/revocation-restore-drill.sh
#
#   1. a consumer cursor issued BEFORE a database restore is answered 409,
#      never a silent 200;
#   2. a coordinator whose feed is enabled but whose generation file is
#      missing refuses to start, instead of serving a feed whose cursors
#      survive a restore.
#
# Why this is a drill and not a unit test: (1) is a property of the DEPLOYMENT
# - the generation marker has to live outside the database, so a test that
# runs inside one database cannot show it. This brings up real containers,
# takes a real pg_dump, restores it, and asks the real HTTP endpoint.
#
# Refuses to touch the preserved runtime: the project name must be given and
# must not be `broauth`.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PROJECT="${BROAUTH_DRILL_PROJECT:?set BROAUTH_DRILL_PROJECT to a disposable compose project name}"
if [ "$PROJECT" = "broauth" ]; then
    echo "refusing to run against the preserved runtime project 'broauth'" >&2
    exit 2
fi
PORT="${BROAUTH_DRILL_PORT:-18093}"
ISSUER="http://localhost:$PORT"
EVIDENCE="${BROAUTH_DRILL_EVIDENCE:-$HOME/broauth-evidence/revocation-drill}"
mkdir -p "$EVIDENCE"
GEN_FILE="$ROOT/.secrets/revocation/generation"
FEED_TOKEN="$(openssl rand -hex 24)"
OVERRIDE="$EVIDENCE/drill.compose.yml"

cat >"$OVERRIDE" <<YML
services:
  broauth-server:
    ports: !override ["$PORT:8080"]
    environment:
      ISSUER_URL: $ISSUER
      BROAUTH_REVOCATION_FEED_TOKEN: $FEED_TOKEN
YML

dc() { docker compose -p "$PROJECT" -f docker-compose.yml -f "$OVERRIDE" "$@"; }
psql_q() { dc exec -T postgres psql -U broauth -d broauth -tAc "$1"; }
# The durable high-water mark, inside the coordinator's own secrets volume.
mark() { dc exec -T broauth-server cat /secrets/revocation-feed-watermark 2>/dev/null || echo "(absent)"; }
feed() { node scripts/revocation-flows.mjs feed "$@"; }
step=0
say() { step=$((step + 1)); echo; echo "=== $step. $*"; }

trap 'echo; echo "(stack left running as $PROJECT; remove with: docker compose -p $PROJECT -f docker-compose.yml -f $OVERRIDE down -v)"' EXIT

say "generation file and stack"
[ -f "$GEN_FILE" ] || scripts/init-secrets.sh >/dev/null
echo "generation on disk: $(cat "$GEN_FILE")"
dc up -d --wait --wait-timeout 600 --build >"$EVIDENCE/up.log" 2>&1
echo "compose up exit=$?  (log: $EVIDENCE/up.log)"

say "a consumer bootstraps a cursor"
boot="$(BROAUTH_ISSUER=$ISSUER BROAUTH_FEED_TOKEN=$FEED_TOKEN feed 0)"
echo "$boot"
GEN_BEFORE="$(jq -r '.body.generation' <<<"$boot")"
echo "feed generation: $GEN_BEFORE"
echo "db generation  : $(psql_q 'SELECT generation FROM revocation_feed_state')"

say "real traffic: every revocation path, over HTTP"
BROAUTH_ISSUER=$ISSUER BROAUTH_FEED_TOKEN=$FEED_TOKEN \
    node scripts/revocation-flows.mjs full | tee "$EVIDENCE/flows.json"

after="$(BROAUTH_ISSUER=$ISSUER BROAUTH_FEED_TOKEN=$FEED_TOKEN feed 0)"
CURSOR="$(jq -r '.body.next_since' <<<"$after")"
echo "cursor after traffic: $CURSOR"
echo "revocation_events rows: $(psql_q 'SELECT count(*) FROM revocation_events')"

say "take the backup a real operator would restore from"
dc exec -T postgres pg_dump -U broauth -d broauth --clean --if-exists >"$EVIDENCE/backup.sql" 2>/dev/null
echo "pg_dump exit=$? bytes=$(wc -c <"$EVIDENCE/backup.sql")"

say "more revocations happen AFTER the backup (these are what a restore loses)"
BROAUTH_ISSUER=$ISSUER BROAUTH_FEED_TOKEN=$FEED_TOKEN \
    node scripts/revocation-flows.mjs full >"$EVIDENCE/flows-post-backup.json" 2>&1
latest="$(BROAUTH_ISSUER=$ISSUER BROAUTH_FEED_TOKEN=$FEED_TOKEN feed 0)"
CURSOR_AHEAD="$(jq -r '.body.next_since' <<<"$latest")"
echo "cursor now: $CURSOR_AHEAD (consumer holds $CURSOR_AHEAD, backup only knows $CURSOR)"

say "let the coordinator flush its high-water mark"
# WATERMARK_FLUSH_SECONDS is 5 (routes::oidc::revocations). The mark is what
# makes the NEXT startup able to tell that the feed moved backwards, so the
# drill must not race it - a real operator's restore is minutes after the
# traffic it loses, not milliseconds.
sleep 7
echo "durable mark now: $(mark)   db max: $(psql_q 'SELECT coalesce(max(sequence_number),0) FROM revocation_events')"

say "restore the database from that backup"
dc exec -T postgres psql -U broauth -d broauth -q <"$EVIDENCE/backup.sql" >"$EVIDENCE/restore.log" 2>&1
echo "restore exit=$?  rows now: $(psql_q 'SELECT count(*) FROM revocation_events')"
echo "db generation after restore (rolled back WITH the data): $(psql_q 'SELECT generation FROM revocation_feed_state')"

say "CASE A - operator forgets to replace the generation file"
echo "The generation in the database came back from the dump UNCHANGED, so it"
echo "still matches what every consumer sends: the generation check cannot fire."
echo "What protects a consumer here is the feed noticing it moved backwards."
echo
echo "a) a cursor from after the backup, i.e. ahead of the restored feed:"
BROAUTH_ISSUER=$ISSUER BROAUTH_FEED_TOKEN=$FEED_TOKEN feed "$CURSOR_AHEAD" "$GEN_BEFORE"
echo
echo "b) THE CASE THAT USED TO BE SILENT - a consumer whose cursor is at or"
echo "   below the restored maximum, polling with the matching generation:"
BROAUTH_ISSUER=$ISSUER BROAUTH_FEED_TOKEN=$FEED_TOKEN feed 0 "$GEN_BEFORE"
echo
echo "c) and a cold consumer bootstrapping from scratch:"
BROAUTH_ISSUER=$ISSUER BROAUTH_FEED_TOKEN=$FEED_TOKEN feed 0

say "CASE A2 - restart WITHOUT rotating the generation: must refuse to start"
echo "durable mark: $(mark)   db max after restore: $(psql_q 'SELECT coalesce(max(sequence_number),0) FROM revocation_events')"
echo "(the mark is higher, so the coordinator must refuse rather than serve a rewound feed)"
dc rm -sf broauth-server >/dev/null 2>&1
dc up -d --wait --wait-timeout 90 broauth-server >"$EVIDENCE/rewound-start.log" 2>&1
echo "compose up exit=$? (non-zero == refused, which is the point)"
echo "last log lines:"
dc logs --tail 3 broauth-server 2>&1 | sed 's/^/    /'
echo "is anything serving on $PORT?"
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$ISSUER/v1/oidc/revocations?since=0" || true)"
echo "    GET /v1/oidc/revocations -> ${code:-no-response} (200 here would be the bug)"

say "CASE B - operator does the documented thing: fresh generation, restart"
python3 -c 'import uuid; print(uuid.uuid4())' >"$GEN_FILE"
NEW_GEN="$(cat "$GEN_FILE")"
echo "new generation on disk: $NEW_GEN"
dc up -d --force-recreate --wait --wait-timeout 300 broauth-server >>"$EVIDENCE/up.log" 2>&1
echo "coordinator restart exit=$?"
echo "db generation now: $(psql_q 'SELECT generation FROM revocation_feed_state')"
echo "the pre-restore cursor and generation:"
BROAUTH_ISSUER=$ISSUER BROAUTH_FEED_TOKEN=$FEED_TOKEN feed "$CURSOR" "$GEN_BEFORE"

say "CASE C - feed enabled, generation file MISSING: must fail closed"
mv "$GEN_FILE" "$GEN_FILE.held"
dc rm -sf broauth-server >/dev/null 2>&1
dc up -d --wait --wait-timeout 90 broauth-server >"$EVIDENCE/missing-file.log" 2>&1
echo "compose up exit=$? (non-zero == refused to start, which is the point)"
echo "coordinator state: $(dc ps -a --format '{{.Service}} {{.State}} {{.ExitCode}}' 2>/dev/null | grep broauth-server)"
echo "last log line:"
dc logs --tail 3 broauth-server 2>&1 | sed 's/^/    /'
echo "is anything serving on $PORT?"
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$ISSUER/v1/oidc/revocations?since=0" || true)"
echo "    GET /v1/oidc/revocations -> ${code:-no-response} (200 here would be the bug)"
mv "$GEN_FILE.held" "$GEN_FILE"

echo
echo "evidence written to $EVIDENCE"
