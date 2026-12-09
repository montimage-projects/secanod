#!/usr/bin/env bash
set -euo pipefail

CLUSTER=secanod-api-gateway-helm-e2e
NETWORK=secanod-api-gateway-helm-e2e
RELEASE=secanod-api-gateway-e2e
NAMESPACE=secanod-api-gateway-e2e
IMAGE=secanod-api-gateway:local
NODE_IMAGE='kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5'
API_HOST=127.0.0.1
API_PORT=19130

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
CHART_DIR="$REPO_ROOT/deploy/helm/secanod-api-gateway"

KUBECONFIG=""
tmp_dir=""
network_created=0
cluster_create_started=0
helm_install_started=0

print_error() {
  printf 'ERROR: %s\n' "$*" >&2
}

print_skip_or_fail() {
  if [[ "${HELM_E2E_REQUIRED:-0}" == "1" ]]; then
    print_error "$*"
    exit 1
  fi
  printf 'SKIP: %s\n' "$*" >&2
  exit 0
}

port_in_use() {
  python3 - "$API_HOST" "$API_PORT" <<'PY'
import socket
import sys

host = sys.argv[1]
port = int(sys.argv[2])
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    try:
        sock.bind((host, port))
    except OSError:
        raise SystemExit(0)
raise SystemExit(1)
PY
}

cleanup() {
  local status=$?
  local cleanup_failed=0
  set +e

  if [[ "$helm_install_started" == "1" ]]; then
    helm uninstall "$RELEASE" --namespace "$NAMESPACE" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1
    kubectl --kubeconfig "$KUBECONFIG" delete namespace "$NAMESPACE" --ignore-not-found=true --wait=false >/dev/null 2>&1
  fi

  if [[ "$cluster_create_started" == "1" ]]; then
    if ! kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1; then
      printf 'WARNING: failed to delete kind cluster %s\n' "$CLUSTER" >&2
      cleanup_failed=1
    fi
  fi

  if [[ "$network_created" == "1" ]]; then
    if ! docker network rm "$NETWORK" >/dev/null 2>&1; then
      printf 'WARNING: failed to delete Docker network %s\n' "$NETWORK" >&2
      cleanup_failed=1
    fi
  fi

  if [[ -n "$tmp_dir" && -d "$tmp_dir" ]]; then
    if ! rm -rf -- "$tmp_dir"; then
      printf 'WARNING: failed to delete temporary directory %s\n' "$tmp_dir" >&2
      cleanup_failed=1
    fi
  fi

  if [[ "$cleanup_failed" == "1" && "$status" == "0" ]]; then
    status=1
  fi
  exit "$status"
}

missing=()
for command_name in docker helm kubectl kind python3; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    missing+=("$command_name")
  fi
done
if ((${#missing[@]} > 0)); then
  print_skip_or_fail "missing required command(s): ${missing[*]}"
fi

if ! docker info >/dev/null 2>&1; then
  print_skip_or_fail "Docker is unavailable"
fi

if port_in_use; then
  print_skip_or_fail "$API_HOST:$API_PORT is occupied"
fi

if docker network inspect "$NETWORK" >/dev/null 2>&1; then
  print_error "refusing to use pre-existing Docker network $NETWORK"
  exit 1
fi

if kind get clusters 2>/dev/null | grep -Fqx "$CLUSTER"; then
  print_error "refusing to use pre-existing kind cluster $CLUSTER"
  exit 1
fi

if docker container inspect "$CLUSTER-control-plane" >/dev/null 2>&1; then
  print_error "refusing to use pre-existing container $CLUSTER-control-plane"
  exit 1
fi

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/secanod-api-gateway-helm-e2e.XXXXXX")
KUBECONFIG="$tmp_dir/kubeconfig"
export KUBECONFIG
trap cleanup EXIT

cat >"$tmp_dir/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  apiServerAddress: ${API_HOST}
  apiServerPort: ${API_PORT}
nodes:
  - role: control-plane
EOF

printf 'Building %s\n' "$IMAGE" >&2
docker build --tag "$IMAGE" "$REPO_ROOT"

printf 'Creating isolated Docker network %s\n' "$NETWORK" >&2
docker network create "$NETWORK" >/dev/null
network_created=1

printf 'Creating throwaway kind cluster %s\n' "$CLUSTER" >&2
cluster_create_started=1
KIND_EXPERIMENTAL_DOCKER_NETWORK="$NETWORK" kind create cluster \
  --name "$CLUSTER" \
  --image "$NODE_IMAGE" \
  --config "$tmp_dir/kind.yaml" \
  --kubeconfig "$KUBECONFIG" \
  --wait 2m

printf 'Loading %s into the throwaway cluster\n' "$IMAGE" >&2
kind load docker-image "$IMAGE" --name "$CLUSTER"

printf 'Installing Helm release %s in namespace %s\n' "$RELEASE" "$NAMESPACE" >&2
helm_install=(
  helm install "$RELEASE" "$CHART_DIR"
  --namespace "$NAMESPACE"
  --create-namespace
  --wait
  --timeout 5m
  --kubeconfig "$KUBECONFIG"
)
helm_install_started=1
"${helm_install[@]}"

selector="app.kubernetes.io/instance=$RELEASE,app.kubernetes.io/name=secanod-api-gateway"
pod_name=$(kubectl --kubeconfig "$KUBECONFIG" get pods \
  --namespace "$NAMESPACE" \
  --selector "$selector" \
  --output jsonpath='{.items[0].metadata.name}')
if [[ -z "$pod_name" ]]; then
  print_error "no gateway pod found for selector $selector"
  exit 1
fi

verify_py=$(cat <<'PY'
import json
import urllib.request

with urllib.request.urlopen("http://127.0.0.1:8000/v1/config", timeout=5) as response:
    config = json.load(response)
assert config["uc"] == "UC5", config
assert config["kafka"]["bootstrap"] == "broker:9092", config
print("verified /v1/config: uc=UC5 kafka.bootstrap=broker:9092")
PY
)

kubectl_exec=(
  kubectl --kubeconfig "$KUBECONFIG"
  exec --namespace "$NAMESPACE" "$pod_name"
  -- python -c "$verify_py"
)
"${kubectl_exec[@]}"

printf 'PASS: Helm chart installed and /v1/config was verified in the throwaway cluster\n' >&2
