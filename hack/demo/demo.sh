#!/usr/bin/env bash
# Nerion demo: a kind cluster with Calico, a small "shop" app with flawed
# NetworkPolicies, the CLI and the operator finding the flaws, then the fixes.
#
# Usage: make demo   (or hack/demo/demo.sh)
# Safe to rerun: it reuses the cluster and resets the shop policies.
# Clean up with: make demo-clean
#
# Settings (environment variables):
#   CLUSTER  kind cluster name            (default nerion-demo)
#   PAUSE    seconds to wait between steps (default 0; demo.tape sets it)
set -euo pipefail

CLUSTER=${CLUSTER:-nerion-demo}
PAUSE=${PAUSE:-0}
CALICO_VERSION=v3.33.1
IMG=nerion-operator:demo
CONTEXT=kind-${CLUSTER}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEMO=${ROOT}/hack/demo
SHOP_NAMESPACES=(shop-frontend shop-checkout shop-payments shop-db)

k() { kubectl --context "${CONTEXT}" "$@"; }
step() {
	printf '\n\033[1;36m==> %s\033[0m\n' "$*"
	sleep "${PAUSE}"
}
fail() {
	printf '\033[1;31merror: %s\033[0m\n' "$*" >&2
	exit 1
}

step "Checking prerequisites"
for tool in docker kind kubectl go; do
	command -v "${tool}" >/dev/null || fail "${tool} is not installed"
done
docker info >/dev/null 2>&1 || fail "Docker is not running"

step "Creating kind cluster '${CLUSTER}' (default CNI disabled, for Calico)"
if kind get clusters | grep -qx "${CLUSTER}"; then
	echo "cluster '${CLUSTER}' already exists, reusing it"
else
	kind create cluster --name "${CLUSTER}" --config "${DEMO}/kind-config.yaml"
fi

step "Installing Calico ${CALICO_VERSION} (a CNI that enforces NetworkPolicy)"
k apply -f "https://raw.githubusercontent.com/projectcalico/calico/${CALICO_VERSION}/manifests/calico.yaml" >/dev/null
k -n kube-system rollout status daemonset/calico-node --timeout=300s
k wait --for=condition=Ready nodes --all --timeout=300s

step "Deploying the shop app and its flawed policies"
k apply -f "${DEMO}/app.yaml"
for ns in "${SHOP_NAMESPACES[@]}"; do
	k -n "${ns}" delete networkpolicy --all --ignore-not-found >/dev/null # reset after an earlier run
done
k apply -f "${DEMO}/bad-policies.yaml"
for ns in "${SHOP_NAMESPACES[@]}"; do
	k -n "${ns}" wait --for=condition=Available deployment --all --timeout=180s >/dev/null
done

step "Building the kubectl-nerion plugin"
mkdir -p "${ROOT}/bin"
(cd "${ROOT}" && go build -o bin/kubectl-nerion ./cmd/kubectl-nerion)
export PATH="${ROOT}/bin:${PATH}"

step "kubectl nerion analyze"
kubectl nerion analyze --context "${CONTEXT}"

step "kubectl nerion analyze --enable-checks NR006 (opt-in egress check)"
kubectl nerion analyze --context "${CONTEXT}" --enable-checks NR006

step "Building and loading the operator image"
make -C "${ROOT}/operator" docker-build IMG="${IMG}" >/dev/null
kind load docker-image "${IMG}" --name "${CLUSTER}"

step "Deploying the operator (it creates a 'default' NerionAudit on its own)"
make -C "${ROOT}/operator" kustomize >/dev/null
"${ROOT}/operator/bin/kustomize" build "${ROOT}/operator/config/default" |
	sed "s|image: controller:latest|image: ${IMG}|" |
	k apply -f - >/dev/null
k -n nerion-operator-system rollout status deployment/nerion-operator-controller-manager --timeout=180s

step "Waiting for the operator's first reports"
for _ in $(seq 1 30); do
	[ "$(k get npr -A --no-headers 2>/dev/null | wc -l)" -ge "${#SHOP_NAMESPACES[@]}" ] && break
	sleep 2
done
sleep 3 # on a rerun the reports already exist: give the operator time to re-audit
k get nerion -A

step "Applying the fixed policies"
k apply -f "${DEMO}/fixes.yaml"
sleep 5 # the operator re-audits within a second or two of each change

step "kubectl nerion analyze (after the fixes)"
kubectl nerion analyze --context "${CONTEXT}"

step "kubectl get nerion -A (after the fixes)"
k get nerion -A

step "Events from the operator"
k get events -A --field-selector reason=FindingsChanged

printf '\n\033[1;32mDemo complete.\033[0m Explore with: kubectl --context %s get npr -A\n' "${CONTEXT}"
printf 'Delete the cluster with: make demo-clean\n'
