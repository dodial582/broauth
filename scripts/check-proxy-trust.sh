#!/usr/bin/env bash
# Every proxy overlay must trust the nginx it actually runs, and nothing outside
# its own network.
#
# broauth-server reads X-Forwarded-For only from addresses in TRUSTED_PROXY_IPS.
# If that list names an address nginx does not have, every client behind the
# proxy is keyed on nginx's own address: one shared rate-limit bucket for
# everyone. If it names an address outside the compose network, it trusts
# something that is not part of this topology. Neither fails at startup, and
# the live E2E job only brings up the base file, so nothing else catches it.
# DESIGN_DELTA 186 moved nginx from 172.18.0.100 to BROAUTH_PROXY_NGINX_IP
# (default 10.218.18.100); docker-compose.postdrill.yml was left trusting the
# old addresses.
#
# Renders each overlay set with its default addresses (an empty --env-file, so
# a local .env never changes the answer) and placeholder values for the
# required secrets - this reads addresses, never secrets.
#
# Falsified: putting the old 172.18.0.100 back into any TRUSTED_PROXY_IPS turns
# this red; so does the built-in control below, which must fail on a list that
# names an address nginx does not have.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
: > "$tmp/empty.env"

# Placeholders for every ${VAR:?...} the overlays require, so `config` can
# interpolate the addresses. Values are never read.
while read -r var; do
    export "$var=placeholder-not-a-secret"
done < <(grep -ohE '\$\{[A-Z0-9_]+:\?' docker-compose*.yml | sed -E 's/^\$\{([A-Z0-9_]+):\?$/\1/' | sort -u)

judge() { # judge <label>, rendered config JSON on stdin
    python3 -c '
import ipaddress, json, sys
label = sys.argv[1]
cfg = json.load(sys.stdin)
services = cfg.get("services", {})
subnets = [ipaddress.ip_network(c["subnet"])
           for net in cfg.get("networks", {}).values()
           for c in ((net or {}).get("ipam") or {}).get("config") or [] if c.get("subnet")]
def pinned(svc):
    return [n.get("ipv4_address") for n in (svc.get("networks") or {}).values()
            if isinstance(n, dict) and n.get("ipv4_address")]
nginx = pinned(services.get("nginx", {}))
bad, checked = [], 0
for name, svc in sorted(services.items()):
    trusted = (svc.get("environment") or {}).get("TRUSTED_PROXY_IPS")
    if not name.startswith("broauth-server") or not trusted:
        continue
    checked += 1
    entries = [e.strip() for e in trusted.split(",") if e.strip()]
    if not nginx:
        bad.append(f"{name}: trusts {entries} but nginx has no pinned address")
    elif nginx[0] not in entries:
        bad.append(f"{name}: trusts {entries}, nginx is at {nginx[0]}")
    for e in entries:
        if not any(ipaddress.ip_address(e) in s for s in subnets):
            bad.append(f"{name}: trusts {e}, outside the network {[str(s) for s in subnets]}")
if checked == 0:
    bad.append("no broauth-server service sets TRUSTED_PROXY_IPS - nothing was checked")
if bad:
    print(f"FAIL {label}:"); [print(f"  {b}") for b in bad]; sys.exit(1)
print(f"ok   {label}: {checked} service(s) trust nginx at {nginx[0]}, all entries inside {[str(s) for s in subnets]}")
' "$1"
}

render() { docker compose --env-file "$tmp/empty.env" "$@" config --format json; }

# Control: the judge must reject a list that names an address nginx lacks.
control='{"services":{"nginx":{"networks":{"default":{"ipv4_address":"10.218.18.100"}}},
 "broauth-server":{"environment":{"TRUSTED_PROXY_IPS":"172.18.0.100"}}},
 "networks":{"default":{"ipam":{"config":[{"subnet":"10.218.18.0/24"}]}}}}'
if judge control >/dev/null <<<"$control"; then
    echo "FAIL: control - a trust list without nginx's address was accepted"
    exit 1
fi
echo "ok   control: a trust list without nginx's address is rejected"

status=0
render -f docker-compose.yml -f docker-compose.proxy.yml | judge "proxy" || status=1
render -f docker-compose.yml -f docker-compose.lb.yml | judge "lb" || status=1
render -f docker-compose.yml -f docker-compose.lb.yml -f docker-compose.postdrill.yml | judge "lb + postdrill" || status=1
exit "$status"
