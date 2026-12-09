#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: questdb-backup.sh --release RELEASE --namespace NAMESPACE --output FILE [--kubeconfig FILE]

Creates a QuestDB checkpoint backup archive for a secanod-event-store Helm release.
EOF
}

release=""
namespace=""
output=""
kubeconfig=""
while (($#)); do
  case "$1" in
    --release) release=${2:?}; shift 2 ;;
    --namespace) namespace=${2:?}; shift 2 ;;
    --output) output=${2:?}; shift 2 ;;
    --kubeconfig) kubeconfig=${2:?}; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "$release" || -z "$namespace" || -z "$output" ]]; then
  usage
  exit 2
fi
if [[ -e "$output" ]]; then
  echo "refusing to overwrite existing backup: $output" >&2
  exit 1
fi
for command_name in kubectl python3 tar; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "missing required command: $command_name" >&2
    exit 1
  fi
done

kubectl_cmd=(kubectl)
if [[ -n "$kubeconfig" ]]; then
  kubectl_cmd+=(--kubeconfig "$kubeconfig")
fi
kctl() {
  "${kubectl_cmd[@]}" "$@"
}

selector_for() {
  printf 'app.kubernetes.io/instance=%s,app.kubernetes.io/component=%s' "$release" "$1"
}

pod_for() {
  kctl get pods --namespace "$namespace" \
    --selector "$(selector_for "$1")" \
    --output jsonpath='{.items[0].metadata.name}'
}

api_pod=$(pod_for api || true)
if [[ -z "$api_pod" ]]; then
  api_pod=$(pod_for ingest || true)
fi
questdb_pod=$(pod_for questdb || true)
if [[ -z "$api_pod" || -z "$questdb_pod" ]]; then
  echo "could not find questdb and an application pod for release $release in namespace $namespace" >&2
  exit 1
fi

questdb_service=$(kctl get services --namespace "$namespace" \
  --selector "$(selector_for questdb)" \
  --output jsonpath='{.items[0].metadata.name}')
if [[ -z "$questdb_service" ]]; then
  echo "could not find the embedded QuestDB Service for release $release in namespace $namespace" >&2
  exit 1
fi
questdb_http_port=$(kctl get service "$questdb_service" --namespace "$namespace" \
  --output jsonpath='{.spec.ports[?(@.name=="http")].port}')
if [[ -z "$questdb_http_port" ]]; then
  echo "embedded QuestDB Service $questdb_service has no http port" >&2
  exit 1
fi
embedded_questdb_url="http://${questdb_service}:${questdb_http_port}"
configured_questdb_url=$(kctl exec --namespace "$namespace" "$api_pod" -- \
  /app/.venv/bin/python -c 'import os; print(os.environ.get("QUESTDB_URL", ""))')
configured_questdb_url=${configured_questdb_url%/}
if [[ "$configured_questdb_url" != "$embedded_questdb_url" ]]; then
  echo "backup supports only the embedded QuestDB Service copied from the release volume" >&2
  echo "application pod uses QUESTDB_URL=$configured_questdb_url, expected $embedded_questdb_url" >&2
  echo "use the external QuestDB installation's own backup procedure instead" >&2
  exit 1
fi

questdb_admin() {
  kctl exec --namespace "$namespace" "$api_pod" -- \
    /app/.venv/bin/python -m secanod_event_store.questdb_admin --url "$embedded_questdb_url" "$@"
}

checkpoint_created=0
tmp_output=""
cleanup() {
  local status=$?
  set +e
  if [[ "$checkpoint_created" == "1" ]]; then
    if ! questdb_admin checkpoint-release >/dev/null; then
      echo "WARNING: failed to release the QuestDB checkpoint" >&2
      status=1
    fi
  fi
  if [[ -n "$tmp_output" && -e "$tmp_output" ]]; then
    rm -f -- "$tmp_output"
  fi
  exit "$status"
}
trap cleanup EXIT

out_dir=$(dirname -- "$output")
out_base=$(basename -- "$output")
mkdir -p -- "$out_dir"
tmp_output=$(mktemp "$out_dir/.${out_base}.tmp.XXXXXX")

checkpoint_in_progress() {
  python3 -c 'import json,sys; rows=json.load(sys.stdin); raise SystemExit(0 if rows and rows[0].get("in_progress") is True else 1)'
}

printf 'Checking for a pre-existing QuestDB checkpoint\n' >&2
status_json=$(questdb_admin checkpoint-status)
if printf '%s' "$status_json" | checkpoint_in_progress; then
  echo "QuestDB already has an active checkpoint; refusing to take ownership of it" >&2
  exit 1
fi

printf 'Creating QuestDB checkpoint through application pod %s\n' "$api_pod" >&2
if ! questdb_admin checkpoint-create --timeout 60 >/dev/null; then
  echo "QuestDB checkpoint creation failed; not releasing it because ownership is ambiguous" >&2
  echo "If the server created a checkpoint before the failure, release it manually after verification" >&2
  exit 1
fi
checkpoint_created=1

status_json=$(questdb_admin checkpoint-status)
if ! printf '%s' "$status_json" | checkpoint_in_progress; then
  echo "QuestDB did not report an active checkpoint: $status_json" >&2
  exit 1
fi

printf 'Copying the complete QuestDB root from pod %s\n' "$questdb_pod" >&2
status_file=/tmp/secanod-questdb-backup-status
remote_tar='rm -f /tmp/secanod-questdb-backup-status; tar -C /var/lib/questdb -cf - .; s=$?; printf %s "$s" > /tmp/secanod-questdb-backup-status; exit 0'
if ! kctl exec --namespace "$namespace" "$questdb_pod" -- sh -c "$remote_tar" >"$tmp_output"; then
  echo "QuestDB root copy failed before tar completed" >&2
  exit 1
fi
tar_status=$(kctl exec --namespace "$namespace" "$questdb_pod" -- cat "$status_file" 2>/dev/null || true)
if [[ ! "$tar_status" =~ ^[0-9]+$ || "$tar_status" -gt 1 ]]; then
  echo "QuestDB root tar failed with status ${tar_status:-unknown}" >&2
  exit 1
fi
if [[ "$tar_status" == "1" ]]; then
  echo "tar reported files changing during the checkpoint copy; accepting the checkpoint-consistent archive" >&2
fi

printf 'Releasing QuestDB checkpoint\n' >&2
questdb_admin checkpoint-release >/dev/null
checkpoint_created=0

if [[ ! -s "$tmp_output" ]]; then
  echo "backup archive is empty" >&2
  exit 1
fi
if ! tar -tf "$tmp_output" >/dev/null 2>&1; then
  echo "backup archive failed local tar verification" >&2
  exit 1
fi
if ! tar -tf "$tmp_output" | awk '/^\.\/db\// { found=1 } END { exit !found }'; then
  echo "backup archive does not contain the QuestDB db directory" >&2
  exit 1
fi

mv -- "$tmp_output" "$output"
tmp_output=""
printf 'PASS: QuestDB backup written to %s\n' "$output" >&2
