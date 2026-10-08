#!/usr/bin/env bash
# Falsify the Docker context boundary with synthetic runtime files. The same
# root context is used by every BroAuth Compose build, including the Rust
# Dockerfiles whose builder stages COPY crates into the image.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ignore_file="${1:-$repo_root/.dockerignore}"
[ -f "$ignore_file" ] || { echo "missing Docker ignore file: $ignore_file" >&2; exit 1; }
command -v docker >/dev/null || { echo 'Docker is required for the build-context guard' >&2; exit 1; }

work="$(mktemp -d /tmp/broauth-build-context.XXXXXXXX)"
trap 'rm -rf -- "$work"' EXIT
context="$work/context"
mkdir -p "$context"
cp "$ignore_file" "$context/.dockerignore"

protected=(
  .env
  crates/broauth-server/.env
  crates/broauth-server/.env.production
  .signer1/identity.txt
  .signer1/key-package.age
  crates/broauth-signer/.signer2/key-package.age
  secrets/coordinator-identity.txt
  crates/broauth-server/secrets/opaque-server-config.age
  .pgdata/PG_VERSION
  docker/nginx/certs/key.pem
  dev-resource-servers/resource-servers.json
  examples/rp-app/client.json
  .policy-live/policy.wasm
  issuer-frost.json
  .git/HEAD
  .git/refs/heads/main
  .git/logs/HEAD
  .git/objects/12/345678
  .git/objects/pack/pack-canary.pack
  crates/broauth-server/.git/objects/12/345678
  sdk/broauth-client/.git
  sdk/broauth-client/node_modules/pkg/index.js
  crates/broauth-server/target/debug/broauth-server
  crates/broauth-token/fuzz/coverage/report.html
  tests/e2e-browser/test-results/result.json
  tests/e2e-browser/playwright-report/index.html
  tests/e2e-browser/.pytest_cache/README.md
  examples/protected-api/__pycache__/verify.pyc
  crates/broauth-server/coverage.profraw
  crates/broauth-server/coverage.profdata
  crates/broauth-server/coverage.gcda
  crates/broauth-server/coverage.gcno
  crates/broauth-server/cpu.cpuprofile
  crates/broauth-server/heap.heapprofile
  crates/broauth-server/server.log
  crates/broauth-server/server.pid
  tools/rate_limit_falsification/bench-output/run.json
  tests/e2e-browser/benchmark-results/run.json
  crates/broauth-server/local-test.tmp
)
for path in "${protected[@]}"; do
  mkdir -p "$context/$(dirname "$path")"
  printf 'SYNTHETIC_CANARY\n' > "$context/$path"
done

# These stand-ins verify that broad exclusions did not break required COPY
# sources. The real repository files are never copied into this probe.
for path in Cargo.toml Cargo.lock crates/broauth-web/static/pkg/broauth_web.js \
            scripts/build-wasm.sh docker/patroni/patroni.yml; do
  mkdir -p "$context/$(dirname "$path")"
  printf 'SOURCE_CANARY\n' > "$context/$path"
done
printf 'FROM scratch\nCOPY . /capture/\n' > "$context/ContextProbe.Dockerfile"
printf 'FROM scratch\nCOPY crates /capture/crates\n' > "$context/CratesProbe.Dockerfile"

for shape in Context Crates; do
  docker buildx build --progress=plain --no-cache \
    -f "$context/${shape}Probe.Dockerfile" \
    --output "type=local,dest=$work/output-$shape" "$context" \
    > "$work/build-$shape.log" 2>&1 || {
      cat "$work/build-$shape.log" >&2
      echo "Docker $shape context probe failed to build" >&2
      exit 1
    }
done

failed=0
for shape in Context Crates; do
  for path in "${protected[@]}"; do
    if [ -e "$work/output-$shape/capture/$path" ]; then
      echo "FAIL: $path entered the $shape COPY shape" >&2
      failed=1
    fi
  done
done
for path in Cargo.toml Cargo.lock crates/broauth-web/static/pkg/broauth_web.js \
            scripts/build-wasm.sh docker/patroni/patroni.yml; do
  if [ ! -e "$work/output-Context/capture/$path" ]; then
    echo "FAIL: required build source $path was excluded" >&2
    failed=1
  fi
done
[ "$failed" -eq 0 ] || exit 1
echo 'PASS: synthetic runtime canaries excluded; required build sources included'
