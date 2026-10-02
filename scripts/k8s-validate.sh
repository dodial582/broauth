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
work="$(mktemp -d /tmp/broauth-k8s-validate.XXXXXXXX)"
trap 'rm -rf -- "$work"' EXIT
render_out="$work/render.yaml"
render_err="$work/render.err"
dryrun_out="$work/dryrun.out"
dryrun_err="$work/dryrun.err"
netpol_out="$work/netpol.out"
netpol_err="$work/netpol.err"
step() { printf '\n== %s\n' "$1"; }
need() { command -v "$1" >/dev/null 2>&1 || { echo "MISSING: $1 - install it and re-run"; exit 2; }; }

# --- static manifest assertions: need NO cluster, gate on their own ---
# These live in scripts/check-k8s-manifests.sh so CI can run the cluster-free
# half on every push (see .github/workflows/ci.yml), independent of the live
# --netpol probe below which needs a real cluster. Run them here too so the
# operator's validation is a superset of what CI enforces.
step "static manifest assertions (scripts/check-k8s-manifests.sh, no cluster needed)"
if ! "$(dirname "$0")/check-k8s-manifests.sh"; then
  echo; echo "STATIC MANIFEST ASSERTIONS FAILED (independent of any cluster)." >&2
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
if kubectl kustomize "$BASE" >"$render_out" 2>"$render_err"; then
  echo "OK: rendered $(grep -c '^kind:' "$render_out" || true) objects -> $render_out"
else
  echo "FAIL: kustomize render"; sed 's/^/  /' "$render_err"; fail=1
fi

# 2. Server-side dry-run - the API server validates schema, PSA, admission.
#    Secrets are NOT applied by the base, so unresolved secretKeyRefs are
#    expected to surface only at runtime, not here.
step "server-side dry-run (schema + admission, no changes made)"
if kubectl apply -k "$BASE" --dry-run=server >"$dryrun_out" 2>"$dryrun_err"; then
  echo "OK: server accepted every object"; sed 's/^/  /' "$dryrun_out" | tail -20
else
  echo "FINDINGS from server-side dry-run:"; sed 's/^/  /' "$dryrun_err"; fail=1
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
  if ! kubectl -n broauth run "$probe" --image=busybox:1.37 --restart=Never --rm -i --quiet \
    --labels='app.kubernetes.io/component=intruder' \
    --command -- sh -c 'nc -w 3 -z signer1.broauth.svc.cluster.local 9100; echo "rc=$?"' \
    >"$netpol_out" 2>"$netpol_err"; then
    echo "  FAIL: NetworkPolicy probe command failed - cannot claim isolation."
    sed 's/^/    /' "$netpol_err"
    fail=1
  elif grep -q 'rc=0' "$netpol_out"; then
    echo "  FAIL: a non-coordinator pod REACHED signer1:9100 - NetworkPolicy NOT enforced (check your CNI)"; fail=1
  elif grep -q 'rc=' "$netpol_out"; then
    cat "$netpol_out"
    echo "  OK: signer1:9100 refused from a non-coordinator pod (isolation enforced)"
  else
    echo "  FAIL: probe output missing reachability result - cannot claim isolation."
    sed 's/^/    /' "$netpol_out"
    fail=1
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
