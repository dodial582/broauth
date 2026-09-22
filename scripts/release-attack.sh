#!/usr/bin/env bash
# Attack the PUBLISHED release images - never a local build.
#
#   BROAUTH_VERSION=sha-<40-hex commit> scripts/release-attack.sh
#
# Every check runs against images pulled from the registry that
# .github/workflows/release.yml published, and the script proves they are the
# ones running:
#
#   1. provenance   each image's keyless Sigstore signature verifies against
#                   the release workflow's identity, and each manifest list
#                   carries both linux/amd64 and linux/arm64
#   2. identity     the release stack starts with --no-build, and every running
#                   container's image ID equals the pulled published image
#   3. DPoP         the live DPoP negative matrix and the full OIDC
#                   authorize -> token -> userinfo flow
#   4. usability    the SDK builds from its lockfile and examples/quickstart.mjs
#                   registers, logs in and verifies an ID token
#   5. signer caps  from inside the stack's network: connections past a signer's
#                   ceiling are shed with 503 + Retry-After, and a client that
#                   never finishes its headers is disconnected
#   6. HA failover  scripts/pg-ha-failover-drill.sh ha, on the released images
#
# Requires port 8080 to be free, Docker logged in to the registry, Node, and a
# Rust toolchain (for the live test binaries). Volumes are kept; the printed
# summary is the result.
set -uo pipefail

: "${BROAUTH_VERSION:?set BROAUTH_VERSION to a published tag, e.g. sha-<commit>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
REGISTRY="${BROAUTH_REGISTRY:-ghcr.io/dodial582}"
# A keyless Sigstore signature binds to the workflow that made it, so the
# identity to verify against is a property of the IMAGE, not of this checkout:
# images published under ghcr.io/reasonable582-collab were signed by
# release.yml in reasonable582-collab/broauth and verify only against that
# identity, while everything published after the 2026-09-23 mirror is signed by
# dodial582/broauth. Hard-coding one slug made the other owner's images fail
# verification, which looks identical to a forged signature. Derive it from the
# image reference's own owner instead; BROAUTH_REPO_SLUG still forces one slug
# for every image, for the case where a fork publishes under its own name.
repo_slug_for() {
    local ref="$1" owner
    if [ -n "${BROAUTH_REPO_SLUG:-}" ]; then printf '%s\n' "$BROAUTH_REPO_SLUG"; return; fi
    owner="${ref#*/}"          # drop the registry host (ghcr.io/)
    owner="${owner%%/*}"       # keep the owner path element
    printf '%s/broauth\n' "$owner"
}
COSIGN_IMAGE="ghcr.io/sigstore/cosign/cosign:v2.4.1"
PROJECT=broauth-release
ISSUER="http://localhost:8080"
export BROAUTH_VERSION BROAUTH_REGISTRY="$REGISTRY"
WORK="$(mktemp -d)"
IMAGES=(broauth-server broauth-signer broauth-dkg-setup broauth-admin-setup broauth-patroni)
declare -A RESULT

# cosign runs in a container, which cannot use the host's Docker credential
# helper - the first run got "UNAUTHORIZED: authentication required" for every
# image and so verified nothing. It gets its own config instead: a GHCR auth
# entry made from `gh auth token`, in a mode-700 directory, deleted on exit.
# The token never appears on a command line.
COSIGN_CFG="$(mktemp -d)"; chmod 700 "$COSIGN_CFG"
trap 'rm -rf "$COSIGN_CFG"' EXIT
if gh auth token >/dev/null 2>&1; then
    python3 - "$COSIGN_CFG/config.json" <<'PY'
import base64, json, os, subprocess, sys
token = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=True).stdout.strip()
user = subprocess.run(["gh", "api", "user", "--jq", ".login"], capture_output=True, text=True, check=True).stdout.strip()
auth = base64.b64encode(f"{user}:{token}".encode()).decode()
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump({"auths": {"ghcr.io": {"auth": auth}}}, f)
PY
fi

record() { RESULT["$1"]="$2"; echo "    [$2] $1"; }

if curl -s -o /dev/null --max-time 2 "$ISSUER/health"; then
    echo "something already answers at $ISSUER - stop it first; this script will not" >&2
    exit 2
fi

# --- 1. provenance -----------------------------------------------------------
echo "==> 1. signatures and architectures of $REGISTRY/*:$BROAUTH_VERSION"
for image in "${IMAGES[@]}"; do
    ref="$REGISTRY/$image:$BROAUTH_VERSION"
    slug="$(repo_slug_for "$ref")"
    # As the invoking user, with a writable HOME. The cosign image runs as UID
    # 65532, which cannot read the mode-600 auth file, so it silently fell back to
    # anonymous access (UNAUTHORIZED). Run as this user instead and its HOME is
    # `/`, where cosign cannot create its Rekor key cache (mkdir /.sigstore:
    # permission denied).
    if docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
        -e DOCKER_CONFIG=/dockercfg -v "$COSIGN_CFG:/dockercfg:ro" "$COSIGN_IMAGE" \
        verify "$ref" \
        --certificate-identity-regexp "^https://github.com/$slug/.github/workflows/release.yml@" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        >"$WORK/cosign-$image.json" 2>"$WORK/cosign-$image.err"; then
        record "signature $image (identity $slug)" PASS
    else
        record "signature $image (identity $slug)" FAIL; tail -3 "$WORK/cosign-$image.err" | sed 's/^/      /'
    fi
    raw="$(docker buildx imagetools inspect "$ref" --raw 2>/dev/null)"
    # Decided by set membership. The first run used a `case` pattern that needed a
    # separate space around each name, so "amd64 arm64" - both present - FAILed.
    if archs="$(python3 -c 'import json,sys
d = json.loads(sys.stdin.read() or "{}")
found = {m["platform"]["architecture"] for m in d.get("manifests", []) if m.get("platform", {}).get("os") == "linux"}
print(" ".join(sorted(found)))
sys.exit(0 if {"amd64", "arm64"} <= found else 1)' <<<"$raw")"; then
        record "multi-arch $image ($archs)" PASS
    else
        record "multi-arch $image (${archs:-none})" FAIL
    fi
done

# --- 2. identity ---------------------------------------------------------------
echo "==> 2. release stack from the registry (--no-build)"
# signer2 gets a small connection ceiling so step 5 can reach it with a handful
# of sockets. Configuration only: it is still the published binary.
cat >"$WORK/attack.override.yml" <<'YML'
services:
  signer2:
    environment:
      SIGNER_MAX_CONNECTIONS: "8"
YML
dc() { docker compose -p "$PROJECT" -f docker-compose.yml -f docker-compose.release.yml -f "$WORK/attack.override.yml" "$@"; }
if dc up -d --wait --no-build >"$WORK/up.log" 2>&1; then
    record "release stack healthy" PASS
else
    record "release stack healthy" FAIL; tail -20 "$WORK/up.log" | sed 's/^/      /'
fi
for pair in broauth-server:broauth-server signer1:broauth-signer signer2:broauth-signer signer3:broauth-signer; do
    svc="${pair%%:*}"; image="${pair#*:}"
    running="$(docker inspect -f '{{.Image}}' "$(dc ps -q "$svc")" 2>/dev/null)"
    published="$(docker image inspect -f '{{.Id}}' "$REGISTRY/$image:$BROAUTH_VERSION" 2>/dev/null)"
    if [ -n "$running" ] && [ "$running" = "$published" ]; then
        record "$svc runs the published $image" PASS
    else
        record "$svc runs the published $image (running=${running:0:19} published=${published:0:19})" FAIL
    fi
done

# --- 3. DPoP and OIDC ------------------------------------------------------------
echo "==> 3. live DPoP negative matrix and full OIDC flow"
if env -u DATABASE_URL SQLX_OFFLINE=true cargo test -p broauth-server \
    --test dpop_negative_matrix_live_docker --test full_oidc_e2e_live_docker \
    -- --ignored --test-threads=1 >"$WORK/live-tests.log" 2>&1; then
    record "live DPoP + OIDC tests ($(grep -E '^test result' "$WORK/live-tests.log" | awk '{s+=$4} END {print s+0}') passed)" PASS
else
    record "live DPoP + OIDC tests" FAIL
    grep -E '^test .* FAILED|panicked' "$WORK/live-tests.log" | head -6 | sed 's/^/      /'
fi

# --- 4. usability -------------------------------------------------------------
echo "==> 4. SDK from its lockfile, then examples/quickstart.mjs"
# The live tests above used the login budget (5 per 60 s per IP).
sleep 61
if npm --prefix sdk/broauth-client ci >"$WORK/sdk.log" 2>&1 \
    && npm --prefix sdk/broauth-client run build >>"$WORK/sdk.log" 2>&1 \
    && BROAUTH_ISSUER="$ISSUER" node examples/quickstart.mjs >"$WORK/quickstart.log" 2>&1; then
    record "SDK build + quickstart (register, login, OIDC, ID token verified)" PASS
else
    record "SDK build + quickstart" FAIL
    tail -8 "$WORK/quickstart.log" "$WORK/sdk.log" 2>/dev/null | sed 's/^/      /'
fi

# --- 5. signer caps -------------------------------------------------------------
echo "==> 5. signer connection ceiling and header timeout, from the stack network"
NETWORK="${PROJECT}_default"
# `-i` is required: without it stdin is not attached, python3 reads an empty
# script and exits 0. The first run recorded a PASS that way while testing
# nothing. The image is pulled first so pull output cannot pass for results.
docker pull -q python:3.12-alpine >/dev/null 2>&1
if docker run --rm -i --network "$NETWORK" python:3.12-alpine python3 - >"$WORK/signer-probe.log" 2>&1 <<'PY'
import socket, sys, time
HOST, PORT, CEILING = "signer2", 9100, 8
REQ = b"GET /dkg/transport-key HTTP/1.1\r\nHost: signer2\r\n\r\n"

def fresh():
    s = socket.create_connection((HOST, PORT), timeout=5)
    return s

# Fill the ceiling with kept-alive connections that have each been served.
held = []
for _ in range(CEILING):
    s = fresh(); s.sendall(REQ)
    first = s.recv(64)
    assert first.startswith(b"HTTP/1.1 "), first
    held.append(s)

shed = 0
for i in range(20):
    s = fresh()
    s.sendall(b"GET /dkg/transport-key HTTP/1.1\r\nHost: signer2\r\nConnection: close\r\n\r\n")
    data = b""
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk: break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    if data.startswith(b"HTTP/1.1 503") and b"retry-after" in data.lower():
        shed += 1
print(f"shed {shed}/20 past a ceiling of {CEILING}")
for s in held: s.close()
time.sleep(1)

# Slowloris: half a header block, then nothing.
s = fresh(); s.settimeout(20)
s.sendall(b"POST /sign/round1 HTTP/1.1\r\nHost: signer2\r\nX-Slowloris: ")
start = time.time()
try:
    while s.recv(4096):
        pass
except socket.timeout:
    print("slowloris connection still open after 20 s"); sys.exit(1)
closed = time.time() - start
print(f"slowloris connection closed after {closed:.1f} s")
ok = shed == 20 and 9 <= closed <= 16
print("PROBE_COMPLETED", "ok" if ok else "not ok")
sys.exit(0 if ok else 1)
PY
then
    if grep -q '^PROBE_COMPLETED ok' "$WORK/signer-probe.log"; then
        record "signer ceiling + header timeout: $(grep -E '^(shed|slowloris)' "$WORK/signer-probe.log" | tr '\n' ';')" PASS
    else
        record "signer ceiling + header timeout: probe exited 0 without completing" FAIL
    fi
else
    record "signer ceiling + header timeout: $(tr '\n' ';' <"$WORK/signer-probe.log" | cut -c1-300)" FAIL
fi

echo "==> stopping $PROJECT (volumes kept)"
dc stop >/dev/null 2>&1

# --- 6. HA failover -------------------------------------------------------------
echo "==> 6. HA failover drill on the released images"
if BROAUTH_VERSION="$BROAUTH_VERSION" bash scripts/pg-ha-failover-drill.sh ha >"$WORK/ha.log" 2>&1; then
    HA_SUMMARY="$(python3 - "$WORK/ha.log" <<'PY'
import json, re, sys
match = re.search(r"\{\n.*?\n\}", open(sys.argv[1]).read(), re.S)
d = json.loads(match.group(0))
print("recovered {}s, lost {}/{}, login after {}, rejoined {}".format(
    d["recovered_after_s"], d["lost"], d["acked"], d["login_after"], d["rejoined_as_replica"]))
PY
)"
    record "HA failover: $HA_SUMMARY" PASS
else
    record "HA failover" FAIL; grep -vE 'setlocale|Container ' "$WORK/ha.log" | tail -20 | sed 's/^/      /'
fi

# --- summary -------------------------------------------------------------------
echo
echo "================ release attack: $REGISTRY @ $BROAUTH_VERSION ================"
fail=0
for key in "${!RESULT[@]}"; do
    printf '%-4s  %s\n' "${RESULT[$key]}" "$key"
    [ "${RESULT[$key]}" = PASS ] || fail=1
done | sort -k2
for key in "${!RESULT[@]}"; do [ "${RESULT[$key]}" = PASS ] || fail=1; done
echo "work dir: $WORK"
exit "$fail"
