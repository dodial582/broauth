#!/usr/bin/env bash
# What does making the high-water mark durable BEFORE the response cost?
#
#   BROAUTH_ISSUER=http://localhost:18094 BROAUTH_FEED_TOKEN=... \
#     BROAUTH_DRILL_PSQL="docker compose -p proj exec -T postgres psql -U broauth -d broauth -c" \
#     scripts/revocation-writethrough-cost.sh [samples]
#
# `FeedMark::persist_through` writes and fsyncs only when the served maximum
# ADVANCES. There are therefore two populations, and averaging them together
# would report a cost most requests never pay:
#
#   control   - repeated polls at an unchanged maximum: no write at all
#   advancing - one new event inserted before each poll: one write + fsync
#
# The event is inserted with SQL rather than by driving a real revocation:
# the subject under measurement is the feed response path, and real
# revocations are paced by the login rate limiter, which would dominate.
set -uo pipefail

ISSUER="${BROAUTH_ISSUER:?set BROAUTH_ISSUER}"
TOKEN="${BROAUTH_FEED_TOKEN:?set BROAUTH_FEED_TOKEN}"
PSQL="${BROAUTH_DRILL_PSQL:?set BROAUTH_DRILL_PSQL to a psql command ending in -c}"
N="${1:-120}"
EVIDENCE="${BROAUTH_DRILL_EVIDENCE:-$HOME/broauth-evidence}"
mkdir -p "$EVIDENCE"
CONTROL="$EVIDENCE/writethrough-control.txt"
ADVANCE="$EVIDENCE/writethrough-advancing.txt"

# limit=1 on purpose. `newest_available` - and therefore whether the mark
# advances - comes from `max(sequence_number)` over the whole table, not from
# the page, so a one-event page still exercises the write. A full page would
# grow by one row per iteration in the advancing population and the delta
# would then be mostly serialization, not the write. Measured that way first,
# which is how the mistake was caught.
poll() {
    curl -s -o /dev/null -w '%{time_total}\n' \
        -H "authorization: Bearer $TOKEN" \
        "$ISSUER/v1/oidc/revocations?since=0&limit=1"
}

insert_event() {
    # zsh does not word-split a command held in a variable, so the caller's
    # psql command is re-split deliberately here.
    eval "$PSQL \"INSERT INTO revocation_events(event_type,subject_id,set_payload) VALUES ('logout',gen_random_uuid(),'{}')\"" >/dev/null 2>&1
}

for _ in 1 2 3; do poll >/dev/null; done

# Advancing first, then control, so both populations see a table of the same
# size and the comparison is not confounded by the rows this drill inserts.
: >"$ADVANCE"
for _ in $(seq "$N"); do
    insert_event
    poll
done >>"$ADVANCE"

: >"$CONTROL"
for _ in $(seq "$N"); do poll; done >>"$CONTROL"

python3 - "$CONTROL" "$ADVANCE" <<'PY'
import sys


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, max(0, round(q / 100 * (len(xs) - 1))))]


rows = {}
for path in sys.argv[1:]:
    vals = [float(l) * 1000 for l in open(path) if l.strip()]
    rows[path.rsplit("/", 1)[-1]] = vals

print(f"{'population':34} {'n':>4} {'p50':>8} {'p95':>8} {'p99':>8} {'max':>8}  (ms)")
for name, v in rows.items():
    print(f"{name:34} {len(v):>4} {pct(v,50):>8.3f} {pct(v,95):>8.3f} "
          f"{pct(v,99):>8.3f} {max(v):>8.3f}")
names = list(rows)
if len(names) == 2:
    a, b = rows[names[0]], rows[names[1]]
    print()
    print(f"delta p50 = {pct(b,50)-pct(a,50):+.3f} ms   "
          f"delta p95 = {pct(b,95)-pct(a,95):+.3f} ms")
PY
