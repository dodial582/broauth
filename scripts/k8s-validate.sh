#!/usr/bin/env bash
# Validate the BroAuth Kubernetes base against a REAL cluster. Does nothing
# destructive by default: server-side dry-run + render + (optionally) a live
# NetworkPolicy deny/allow probe in a throwaway namespace.
#
#   scripts/k8s-validate.sh              # dry-run + render only (safe anywhere)
#   scripts/k8s-validate.sh --netpol     # also run a live NetworkPolicy probe
#
# It refuses rather than pretends when the prerequisites are absent - this is
# the "fire the millisecond a cluster attaches" harness, not a simulation.
set -uo pipefail

BASE="$(cd "$(dirname "$0")/.." && pwd)/deploy/kubernetes/base"
NETPOL=0; [ "${1:-}" = "--netpol" ] && NETPOL=1
fail=0
step() { printf '\n== %s\n' "$1"; }
need() { command -v "$1" >/dev/null 2>&1 || { echo "MISSING: $1 - install it and re-run"; exit 2; }; }

# --- static manifest assertions: need NO cluster, gate on their own ---
# Regression guard (docs/DESIGN_DELTA.md #165). The DKG `wait-for-signers` init
# probes the signers with the bash `/dev/tcp/<host>/<port>` pseudo-device, which
# the image's `/bin/sh` (dash) does NOT support - under `/bin/sh` the loop can
# never succeed and the DKG ceremony hangs forever (Init:0/2). That was only
# caught by a live kind run; nothing else exercises this manifest. Assert it
# here so reverting the shell fails fast, with or without a cluster.
assert_manifests() {
  step "static manifest assertions (no cluster needed)"
  local dkg="$BASE/dkg-job.yaml"
  # The wait-for-signers container block, up to the next container.
  local wfs
  wfs="$(awk '/- name: wait-for-signers/{c=1} c&&/- name: install-signers-json/{c=0} c' "$dkg")"
  if [ -z "$wfs" ]; then
    echo "FAIL: could not find the wait-for-signers init container in dkg-job.yaml"; fail=1; return
  fi
  # Inspect only the real command, never comments (which mention both shells):
  # strip whole-line YAML comments first, then read the interpreter and probe.
  local code shell
  code="$(printf '%s\n' "$wfs" | grep -vE '^[[:space:]]*#')"
  shell="$(printf '%s\n' "$code" | grep -oE '/bin/(bash|sh)' | head -1)"
  if printf '%s\n' "$code" | grep -q '/dev/tcp'; then
    if [ "$shell" = "/bin/bash" ]; then
      echo "OK: DKG wait-for-signers probes with /dev/tcp under /bin/bash"
    else
      echo "FAIL: DKG wait-for-signers uses /dev/tcp under '${shell:-unknown}', not /bin/bash -"
      echo "      dash has no /dev/tcp, so the ceremony hangs forever. See DESIGN_DELTA #165."
      fail=1
    fi
  else
    echo "NOTE: wait-for-signers no longer uses /dev/tcp - shell-builtin guard N/A"
    echo "      (if it now uses nc/curl/python, confirm the image actually ships it)."
  fi
}
assert_manifests
if [ "$fail" != 0 ]; then
  echo; echo "STATIC MANIFEST ASSERTIONS FAILED (independent of any cluster)."
  echo "This check needs no cluster and can run in CI: scripts/k8s-validate.sh exits"
  echo "non-zero here even when no cluster is attached."
  exit 1
fi

need kubectl
if ! kubectl cluster-info >/dev/null 2>&1; then
  echo "NO CLUSTER: kubectl cannot reach a cluster. Nothing validated (not simulated)."
  echo "Attach a cluster (kind create cluster / real kubeconfig) and re-run."
  exit 2
fi
echo "cluster: $(kubectl config current-context 2>/dev/null) / $(kubectl version -o json 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin).get("serverVersion",{}).get("gitVersion","?"))' 2>/dev/null || echo '?')"

# 1. Render (kustomize) - proves the base assembles.
step "kustomize render"
if kubectl kustomize "$BASE" >/tmp/broauth-render.yaml 2>/tmp/broauth-render.err; then
  echo "OK: rendered $(grep -c '^kind:' /tmp/broauth-render.yaml) objects -> /tmp/broauth-render.yaml"
else
  echo "FAIL: kustomize render"; sed 's/^/  /' /tmp/broauth-render.err; fail=1
fi

# 2. Server-side dry-run - the API server validates schema, PSA, admission.
#    Secrets are NOT applied by the base, so unresolved secretKeyRefs are
#    expected to surface only at runtime, not here.
step "server-side dry-run (schema + admission, no changes made)"
if kubectl apply -k "$BASE" --dry-run=server >/tmp/broauth-dryrun.out 2>/tmp/broauth-dryrun.err; then
  echo "OK: server accepted every object"; sed 's/^/  /' /tmp/broauth-dryrun.out | tail -20
else
  echo "FINDINGS from server-side dry-run:"; sed 's/^/  /' /tmp/broauth-dryrun.err; fail=1
fi

# 3. Pod Security: confirm the namespace enforces 'restricted' and nothing warns.
step "Pod Security Admission level on the namespace"
kubectl get ns broauth -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}' 2>/dev/null \
  | grep -q restricted && echo "OK: namespace enforces restricted" \
  || echo "NOTE: namespace not yet created / not labelled restricted (created by the base)"

# 4. Live NetworkPolicy proof (opt-in; needs an enforcing CNI). This is the
#    ONLY way to know the signer isolation is real - a manifest cannot prove it.
if [ "$NETPOL" = 1 ]; then
  step "LIVE NetworkPolicy deny/allow probe (throwaway namespace)"
  echo "  This requires the base already applied for real (signers running)."
  probe='broauth-netpol-probe'
  # A pod OUTSIDE the coordinator/dkg selectors must NOT reach a signer:9100.
  kubectl -n broauth run "$probe" --image=busybox:1.37 --restart=Never --rm -i --quiet \
    --labels='app.kubernetes.io/component=intruder' \
    --command -- sh -c 'nc -w 3 -z signer1.broauth.svc.cluster.local 9100; echo "rc=$?"' \
    2>/dev/null | tee /tmp/broauth-netpol.out
  if grep -q 'rc=0' /tmp/broauth-netpol.out; then
    echo "  FAIL: a non-coordinator pod REACHED signer1:9100 - NetworkPolicy NOT enforced (check your CNI)"; fail=1
  else
    echo "  OK: signer1:9100 refused from a non-coordinator pod (isolation enforced)"
  fi
else
  step "NetworkPolicy live probe"
  echo "  SKIPPED (pass --netpol, with the base applied, to prove signer isolation)."
  echo "  UNKNOWN until run: a manifest declaring NetworkPolicy proves nothing without an enforcing CNI."
fi

echo
if [ "$fail" = 0 ]; then echo "VALIDATION PASSED (for the checks that ran)."; else echo "VALIDATION FOUND ISSUES - see above."; fi
echo "Reminder: dry-run + render + a deny probe are NOT a full production proof."
echo "Still UNKNOWN until exercised: DKG bootstrap, reschedule/node-loss, recovery, capacity."
exit "$fail"
