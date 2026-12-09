#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: questdb-restore.sh --release RELEASE --namespace NAMESPACE --backup FILE [--kubeconfig FILE]

Restores a QuestDB checkpoint backup into a secanod-event-store Helm release.
The release is scaled down while the volume is replaced, then scaled back up.
EOF
}

release=""
namespace=""
backup=""
kubeconfig=""
while (($#)); do
  case "$1" in
    --release) release=${2:?}; shift 2 ;;
    --namespace) namespace=${2:?}; shift 2 ;;
    --backup) backup=${2:?}; shift 2 ;;
    --kubeconfig) kubeconfig=${2:?}; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "$release" || -z "$namespace" || -z "$backup" ]]; then
  usage
  exit 2
fi
if [[ ! -s "$backup" ]] || ! tar -tf "$backup" >/dev/null 2>&1; then
  echo "backup is missing, empty, or not a readable tar archive: $backup" >&2
  exit 1
fi
if ! tar -tf "$backup" | awk '/^(\.\/)?db(\/|$)/ { found=1 } END { exit !found }'; then
  echo "backup archive does not contain the required QuestDB db directory: $backup" >&2
  exit 1
fi
for command_name in kubectl tar; do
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

name_for() {
  local kind=$1
  local component=$2
  kctl get "$kind" --namespace "$namespace" \
    --selector "$(selector_for "$component")" \
    --output jsonpath='{.items[0].metadata.name}'
}

wait_pods_gone() {
  local component=$1
  local deadline=$((SECONDS + 120))
  while true; do
    local pods
    pods=$(kctl get pods --namespace "$namespace" --selector "$(selector_for "$component")" \
      --no-headers 2>/dev/null || true)
    if [[ -z "$pods" ]]; then
      return 0
    fi
    if ((SECONDS >= deadline)); then
      echo "timed out waiting for $component pods to terminate" >&2
      return 1
    fi
    sleep 1
  done
}

api_deploy=$(name_for deployments api)
ingest_deploy=$(name_for deployments ingest)
questdb_deploy=$(name_for deployments questdb)
pvc_name=$(name_for pvc questdb)
if [[ -z "$api_deploy" || -z "$ingest_deploy" || -z "$questdb_deploy" || -z "$pvc_name" ]]; then
  echo "could not find release deployments and QuestDB PVC in namespace $namespace" >&2
  exit 1
fi
questdb_image=$(kctl get deployment "$questdb_deploy" --namespace "$namespace" \
  --output jsonpath='{.spec.template.spec.containers[0].image}')
api_replicas=$(kctl get deployment "$api_deploy" --namespace "$namespace" --output jsonpath='{.spec.replicas}')
ingest_replicas=$(kctl get deployment "$ingest_deploy" --namespace "$namespace" --output jsonpath='{.spec.replicas}')
api_replicas=${api_replicas:-1}
ingest_replicas=${ingest_replicas:-1}

helper_pod=$(printf 'questdb-restore-%s-%s' "$(date +%s)" "$$" | cut -c1-63)
helper_created=0
completed=0
cleanup() {
  local status=$?
  set +e
  if [[ "$helper_created" == "1" ]]; then
    kctl delete pod "$helper_pod" --namespace "$namespace" --ignore-not-found=true --wait=true >/dev/null 2>&1
  fi
  if [[ "$completed" != "1" && "$status" != "0" ]]; then
    echo "restore incomplete; inspect the release before scaling workloads manually" >&2
  fi
  exit "$status"
}
trap cleanup EXIT

printf 'Scaling down API, ingest and QuestDB deployments\n' >&2
kctl scale deployment "$api_deploy" --namespace "$namespace" --replicas=0 >/dev/null
kctl scale deployment "$ingest_deploy" --namespace "$namespace" --replicas=0 >/dev/null
kctl scale deployment "$questdb_deploy" --namespace "$namespace" --replicas=0 >/dev/null
wait_pods_gone api
wait_pods_gone ingest
wait_pods_gone questdb

printf 'Starting temporary restore helper pod %s\n' "$helper_pod" >&2
cat <<EOF | kctl apply --namespace "$namespace" --filename - >/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: ${helper_pod}
  labels:
    app.kubernetes.io/instance: ${release}
    app.kubernetes.io/component: questdb-restore-helper
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsUser: 0
    runAsGroup: 0
  containers:
    - name: restore-helper
      image: ${questdb_image}
      imagePullPolicy: IfNotPresent
      command: ["/bin/sh", "-c", "sleep infinity"]
      volumeMounts:
        - name: questdb-data
          mountPath: /var/lib/questdb
  volumes:
    - name: questdb-data
      persistentVolumeClaim:
        claimName: ${pvc_name}
EOF
helper_created=1
kctl wait --namespace "$namespace" --for=condition=Ready "pod/$helper_pod" --timeout=120s >/dev/null

printf 'Replacing the QuestDB root from %s\n' "$backup" >&2
kctl exec --namespace "$namespace" "$helper_pod" -- \
  sh -ec 'find /var/lib/questdb -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +'
kctl exec --namespace "$namespace" --stdin "$helper_pod" -- \
  tar -C /var/lib/questdb -xf - <"$backup"
kctl exec --namespace "$namespace" "$helper_pod" -- \
  sh -ec 'test -d /var/lib/questdb/db && touch /var/lib/questdb/_restore && chown -R 10001:10001 /var/lib/questdb'

printf 'Deleting restore helper before starting QuestDB\n' >&2
kctl delete pod "$helper_pod" --namespace "$namespace" --wait=true >/dev/null
helper_created=0

printf 'Starting QuestDB and waiting for checkpoint restore\n' >&2
kctl scale deployment "$questdb_deploy" --namespace "$namespace" --replicas=1 >/dev/null
kctl rollout status "deployment/$questdb_deploy" --namespace "$namespace" --timeout=300s >/dev/null
questdb_pod=$(kctl get pods --namespace "$namespace" --selector "$(selector_for questdb)" \
  --output jsonpath='{.items[0].metadata.name}')
if [[ -z "$questdb_pod" ]]; then
  echo "QuestDB pod not found after restore" >&2
  exit 1
fi
if ! kctl exec --namespace "$namespace" "$questdb_pod" -- \
  sh -ec 'test ! -e /var/lib/questdb/_restore'; then
  echo "QuestDB did not consume the _restore trigger; restore failed" >&2
  exit 1
fi

printf 'Scaling API and ingest back up\n' >&2
kctl scale deployment "$api_deploy" --namespace "$namespace" --replicas="$api_replicas" >/dev/null
kctl scale deployment "$ingest_deploy" --namespace "$namespace" --replicas="$ingest_replicas" >/dev/null
kctl rollout status "deployment/$api_deploy" --namespace "$namespace" --timeout=300s >/dev/null
completed=1
printf 'PASS: QuestDB backup restored into release %s\n' "$release" >&2
