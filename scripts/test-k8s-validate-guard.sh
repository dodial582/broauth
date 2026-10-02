#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_SCRIPT="${1:-$SCRIPT_DIR/k8s-validate.sh}"
work="$(mktemp -d /tmp/broauth-k8s-validate-test.XXXXXXXX)"
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/bin" "$work/scripts"

cp "$SOURCE_SCRIPT" "$work/scripts/k8s-validate.sh"
chmod +x "$work/scripts/k8s-validate.sh"
cat > "$work/scripts/check-k8s-manifests.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
exit 0
SH
chmod +x "$work/scripts/check-k8s-manifests.sh"

cat > "$work/bin/kubectl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  cluster-info)
    exit 0
    ;;
  config)
    [ "${2:-}" = "current-context" ] || exit 2
    printf 'test-context\n'
    ;;
  version)
    [ "${2:-}" = "-o" ] && [ "${3:-}" = "json" ] || exit 2
    printf '{"serverVersion":{"gitVersion":"v1.30.0"}}\n'
    ;;
  kustomize)
    printf 'kind: Namespace\n'
    ;;
  apply)
    printf 'namespace/broauth configured (server dry run)\n'
    ;;
  get)
    [ "${2:-}" = "ns" ] || exit 2
    printf 'restricted'
    ;;
  -n)
    if [ "${2:-}" != "broauth" ] || [ "${3:-}" != "run" ]; then
      exit 2
    fi
    if [ "${KUBECTL_NETPOL_FAIL:-0}" = "1" ]; then
      echo "forbidden" >&2
      exit 42
    fi
    printf 'rc=1\n'
    ;;
  *)
    exit 2
    ;;
esac
SH
chmod +x "$work/bin/kubectl"

assert_contains() {
  local file="$1" needle="$2"
  grep -Fq "$needle" "$file" || {
    echo "expected to find '$needle' in $file" >&2
    cat "$file" >&2
    exit 1
  }
}

assert_not_contains() {
  local file="$1" needle="$2"
  if grep -Fq "$needle" "$file"; then
    echo "expected not to find '$needle' in $file" >&2
    cat "$file" >&2
    exit 1
  fi
}

echo "==> netpol probe failure must fail closed"
set +e
PATH="$work/bin:$PATH" KUBECTL_NETPOL_FAIL=1 "$work/scripts/k8s-validate.sh" --netpol >"$work/fail.log" 2>&1
status=$?
set -e
[ "$status" -ne 0 ] || { echo "expected non-zero exit on netpol probe failure" >&2; cat "$work/fail.log" >&2; exit 1; }
assert_contains "$work/fail.log" "FAIL: NetworkPolicy probe command failed - cannot claim isolation."
assert_not_contains "$work/fail.log" "OK: signer1:9100 refused from a non-coordinator pod (isolation enforced)"

echo "==> successful probe should pass and use unique temp paths"
PATH="$work/bin:$PATH" "$work/scripts/k8s-validate.sh" --netpol >"$work/pass.log" 2>&1
assert_contains "$work/pass.log" "OK: signer1:9100 refused from a non-coordinator pod (isolation enforced)"
assert_contains "$work/pass.log" "OK: rendered 1 objects -> /tmp/broauth-k8s-validate."
[ ! -e /tmp/broauth-render.yaml ] || { echo "legacy fixed tmp file /tmp/broauth-render.yaml should not be created" >&2; exit 1; }

echo "PASS: k8s-validate guardrails hold"
