#!/usr/bin/env bash
# Every long-running service in every shipped compose file must restart after
# a crash. Without a restart policy, a process that dies - an OOM kill, a
# panic, a host reboot - stays down until someone notices, and a signer or the
# coordinator down is authentication down.
#
# One-shot jobs are exempt: a service with `restart: "no"` explicitly set and
# depended on with `service_completed_successfully` (dkg-setup), or one behind
# a profile (admin-setup, run on demand).
#
# Measured, not assumed: `restart: unless-stopped` restarts a container whose
# process is killed (kill -9 from the host PID namespace: restart count 0 -> 1),
# but NOT one stopped with `docker kill`/`docker stop` - Docker treats those as
# deliberate. This checks configuration; scripts/self-healing-drill.sh
# measures the behaviour.
set -euo pipefail
cd "$(dirname "$0")/.."

check() { # check <compose files...>
    # --no-interpolate: since DESIGN_DELTA #185 the compose files read their
    # secrets from the environment, so plain `config` fails without a .env.
    # This check reads restart policies, never values, so leaving ${...}
    # unexpanded is exactly right - and it keeps the guard runnable in CI,
    # which has no .env and must not need one.
    docker compose "$@" config --no-interpolate --format json | python3 -c '
import json, sys
cfg = json.load(sys.stdin)
bad = []
for name, svc in sorted(cfg.get("services", {}).items()):
    if svc.get("profiles"):
        continue
    policy = svc.get("restart")
    if policy == "no":
        continue  # an explicit one-shot job
    if policy not in ("always", "unless-stopped"):
        bad.append(f"{name} (restart: {policy!r})")
label = sys.argv[1]
if bad:
    print(f"FAIL {label}: no restart policy on " + ", ".join(bad))
    sys.exit(1)
print(f"ok   {label}")
' "$*"
}

status=0
check -f docker-compose.yml || status=1
check -f docker-compose.yml -f docker-compose.pg-ha.yml || status=1
exit "$status"
