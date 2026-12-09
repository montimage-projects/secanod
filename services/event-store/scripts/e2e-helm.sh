#!/usr/bin/env bash
set -euo pipefail

CLUSTER=secanod-event-store-helm-e2e
NETWORK=secanod-event-store-helm-e2e
RELEASE=secanod-event-store-e2e
NAMESPACE=secanod-event-store-e2e
IMAGE=secanod-event-store-api:local
NODE_IMAGE='kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5'
API_HOST=127.0.0.1
API_PORT=19120

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
CHART_DIR="$REPO_ROOT/deploy/helm/secanod-event-store"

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
    sock.settimeout(1)
    raise SystemExit(0 if sock.connect_ex((host, port)) == 0 else 1)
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
for command_name in docker helm kubectl kind python3 tar; do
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

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/secanod-event-store-helm-e2e.XXXXXX")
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
helm_install_started=1
helm install "$RELEASE" "$CHART_DIR" \
  --namespace "$NAMESPACE" \
  --create-namespace \
  --wait \
  --timeout 5m \
  --kubeconfig "$KUBECONFIG"

selector_for() {
  printf 'app.kubernetes.io/instance=%s,app.kubernetes.io/component=%s' "$RELEASE" "$1"
}

pod_for() {
  kubectl --kubeconfig "$KUBECONFIG" get pods \
    --namespace "$NAMESPACE" \
    --selector "$(selector_for "$1")" \
    --output jsonpath='{.items[0].metadata.name}'
}

api_pod=$(pod_for api)
if [[ -z "$api_pod" ]]; then
  print_error "no API pod found"
  exit 1
fi

api_service="${RELEASE}-api"
redpanda_service="${RELEASE}-redpanda"

printf 'Verifying API health inside the cluster\n' >&2
kubectl --kubeconfig "$KUBECONFIG" exec --stdin --namespace "$NAMESPACE" "$api_pod" -- \
  /app/.venv/bin/python - "$api_service" <<'PY'
import json
import sys
import urllib.request

service = sys.argv[1]
with urllib.request.urlopen(f"http://{service}:8000/v1/health", timeout=5) as response:
    body = json.load(response)
assert body["status"] == "ok", body
print("api health ok")
PY

printf 'Replaying synthetic alert fixtures inside the cluster\n' >&2
kubectl --kubeconfig "$KUBECONFIG" exec --namespace "$NAMESPACE" "$api_pod" -- \
  /app/.venv/bin/secanod-event-store-replay /app/fixtures/d1_alerts.json \
  --bootstrap-servers "$redpanda_service:9092" >&2

expected_count=$(kubectl --kubeconfig "$KUBECONFIG" exec --stdin --namespace "$NAMESPACE" "$api_pod" -- \
  /app/.venv/bin/python - <<'PY'
import json

print(len(json.load(open("/app/fixtures/d1_alerts.json", encoding="utf-8"))))
PY
)

printf 'Waiting for %s fixture alerts to be ingested\n' "$expected_count" >&2
baseline_json=$(kubectl --kubeconfig "$KUBECONFIG" exec --stdin --namespace "$NAMESPACE" "$api_pod" -- \
  /app/.venv/bin/python - "$api_service" "$expected_count" <<'PY'
import json
import sys
import time
import urllib.request

service = sys.argv[1]
expected = int(sys.argv[2])
url = f"http://{service}:8000/v1/alerts"
deadline = time.time() + 90
last = None
while time.time() < deadline:
    with urllib.request.urlopen(url, timeout=5) as response:
        body = json.load(response)
    last = body
    if body["count"] == expected:
        ids = sorted(item["stixId"] for item in body["items"])
        print(json.dumps({"count": body["count"], "ids": ids}, sort_keys=True))
        raise SystemExit(0)
    time.sleep(1)
raise AssertionError(f"expected {expected} alerts, last response: {last}")
PY
)
printf '%s\n' "$baseline_json" >"$tmp_dir/baseline.json"

backup_file="$tmp_dir/questdb-backup.tar"
printf 'Running backup procedure\n' >&2
"$REPO_ROOT/scripts/questdb-backup.sh" \
  --release "$RELEASE" \
  --namespace "$NAMESPACE" \
  --output "$backup_file" \
  --kubeconfig "$KUBECONFIG"

printf 'Producing a post-backup sentinel alert\n' >&2
kubectl --kubeconfig "$KUBECONFIG" exec --stdin --namespace "$NAMESPACE" "$api_pod" -- \
  /app/.venv/bin/python - "$api_service" "$redpanda_service" "$expected_count" <<'PY'
import copy
import json
import sys
import time
import urllib.request

from kafka import KafkaProducer

api_service = sys.argv[1]
redpanda_service = sys.argv[2]
baseline_count = int(sys.argv[3])
messages = json.load(open("/app/fixtures/d1_alerts.json", encoding="utf-8"))
message = copy.deepcopy(messages[0])
message["eventId"] = "ffffffff-ffff-4fff-bfff-ffffffffffff"
message["payload"]["id"] = "bundle--ffffffff-ffff-4fff-bfff-ffffffffffff"
producer = KafkaProducer(
    bootstrap_servers=f"{redpanda_service}:9092",
    acks="all",
    value_serializer=lambda value: json.dumps(value, separators=(",", ":")).encode("utf-8"),
)
try:
    producer.send("secanod.int.rule-alerts", message)
    producer.flush()
finally:
    producer.close()

url = f"http://{api_service}:8000/v1/alerts"
deadline = time.time() + 60
last = None
while time.time() < deadline:
    with urllib.request.urlopen(url, timeout=5) as response:
        body = json.load(response)
    last = body
    ids = {item["stixId"] for item in body["items"]}
    if body["count"] == baseline_count + 1 and message["payload"]["id"] in ids:
        print("post-backup sentinel alert present")
        raise SystemExit(0)
    time.sleep(1)
raise AssertionError(f"sentinel alert was not ingested; last response: {last}")
PY

printf 'Running restore procedure (this replaces only the throwaway test volume)\n' >&2
"$REPO_ROOT/scripts/questdb-restore.sh" \
  --release "$RELEASE" \
  --namespace "$NAMESPACE" \
  --backup "$backup_file" \
  --kubeconfig "$KUBECONFIG"

printf 'Comparing restored alerts with the pre-backup baseline\n' >&2
api_pod=$(pod_for api)
after_json=$(kubectl --kubeconfig "$KUBECONFIG" exec --stdin --namespace "$NAMESPACE" "$api_pod" -- \
  /app/.venv/bin/python - "$api_service" "$expected_count" <<'PY'
import json
import sys
import time
import urllib.request

service = sys.argv[1]
expected = int(sys.argv[2])
url = f"http://{service}:8000/v1/alerts"
deadline = time.time() + 60
last = None
while time.time() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            body = json.load(response)
    except Exception as exc:
        last = repr(exc)
        time.sleep(1)
        continue
    last = body
    if body["count"] == expected:
        ids = sorted(item["stixId"] for item in body["items"])
        print(json.dumps({"count": body["count"], "ids": ids}, sort_keys=True))
        raise SystemExit(0)
    time.sleep(1)
raise AssertionError(f"expected {expected} restored alerts, last response: {last}")
PY
)
printf '%s\n' "$after_json" >"$tmp_dir/after.json"
python3 - "$tmp_dir/baseline.json" "$tmp_dir/after.json" <<'PY'
import json
import sys

before = json.load(open(sys.argv[1], encoding="utf-8"))
after = json.load(open(sys.argv[2], encoding="utf-8"))
assert after == before, {"before": before, "after": after}
print(f"restored alert set matches baseline exactly ({before['count']} alerts)")
PY

printf 'PASS: Helm install, QuestDB backup and restore drill completed\n' >&2
