#!/usr/bin/env bash
# Nerion demo: a kind cluster with Calico, a small "shop" app with flawed
# NetworkPolicies, the CLI and the operator finding the flaws, then the fixes.
#
# Usage: make demo   (or hack/demo/demo.sh)
# Safe to rerun: it reuses the cluster and resets the shop policies.
# It stops with an error if the findings are not what it expects, so CI
# runs it as the end-to-end test (.github/workflows/e2e.yml).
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
# expect_exit CODE COMMAND...: run COMMAND, stop the demo unless it exits with CODE.
expect_exit() {
	local want=$1 got=0
	shift
	"$@" || got=$?
	[ "${got}" -eq "${want}" ] || fail "expected exit ${want}, got ${got}: $*"
}
# wait_for_audit REGEX: wait until the default audit's "critical high medium low" counts match REGEX.
wait_for_audit() {
	local want=$1 got=""
	for _ in $(seq 1 60); do
		got=$(k get npa default -o jsonpath='{.status.summary.critical} {.status.summary.high} {.status.summary.medium} {.status.summary.low}' 2>/dev/null || true)
		[[ "${got}" =~ ${want} ]] && return 0
		sleep 2
	done
	fail "operator counts (critical high medium low) are '${got}', expected '${want}'"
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
expect_exit 1 kubectl nerion analyze --context "${CONTEXT}" --fail-on high

step "kubectl nerion analyze --enable-checks NR006 (opt-in egress check)"
kubectl nerion analyze --context "${CONTEXT}" --enable-checks NR006

step "Building and loading the operator image"
if ! build_log=$(make -C "${ROOT}/operator" docker-build IMG="${IMG}" 2>&1); then
	echo "${build_log}" >&2
	fail "building the operator image failed"
fi
kind load docker-image "${IMG}" --name "${CLUSTER}" >/dev/null 2>&1 || fail "loading the image into kind failed"
echo "image ${IMG} built and loaded into kind"

step "Deploying the operator (it creates a 'default' NerionAudit on its own)"
make -C "${ROOT}/operator" kustomize >/dev/null
"${ROOT}/operator/bin/kustomize" build "${ROOT}/operator/config/default" |
	sed "s|image: controller:latest|image: ${IMG}|" |
	k apply -f - >/dev/null
# The image tag never changes, so restart to pick up a rebuilt image on reruns.
k -n nerion-operator-system rollout restart deployment/nerion-operator-controller-manager >/dev/null
k -n nerion-operator-system rollout status deployment/nerion-operator-controller-manager --timeout=180s >/dev/null
echo "operator running in namespace nerion-operator-system"

step "Waiting for the operator to report the flaws"
wait_for_audit '^0 [1-9]' # high findings from the flawed policies
k get nerion -A

step "Applying the fixed policies"
k apply -f "${DEMO}/fixes.yaml"
wait_for_audit '^0 0 0 0$' # only Info (NR007) is left

step "kubectl nerion analyze (after the fixes)"
expect_exit 0 kubectl nerion analyze --context "${CONTEXT}" --fail-on low

step "kubectl get nerion -A (after the fixes)"
k get nerion -A

step "Latest event from the operator"
k get events -A --field-selector reason=FindingsChanged --sort-by=.eventTime | sed -n '1p;$p'

printf '\n\033[1;32mDemo complete.\033[0m Explore with: kubectl --context %s get npr -A\n' "${CONTEXT}"
printf 'Delete the cluster with: make demo-clean\n'
