#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

COUNT=${1:-300}
COMPOSE=(docker compose -p secanod-api-gateway -f deploy/compose.yml)

if docker ps -a --format '{{.Names}}' | grep -q '^secanod-api-gateway-'; then
  echo "refusing to reuse existing secanod-api-gateway Docker containers" >&2
  exit 2
fi
if docker network ls --format '{{.Name}}' | grep -q '^secanod-api-gateway-network$'; then
  echo "refusing to reuse existing secanod-api-gateway Docker network" >&2
  exit 2
fi
if docker volume ls --format '{{.Name}}' | grep -q '^secanod-api-gateway-broker-data$'; then
  echo "refusing to reuse existing secanod-api-gateway Docker volume" >&2
  exit 2
fi

RSS_SAMPLES=$(mktemp "${TMPDIR:-/tmp}/secanod-api-gateway-rss.XXXXXX")
MEASUREMENT_OUTPUT=$(mktemp "${TMPDIR:-/tmp}/secanod-api-gateway-measurement.XXXXXX.json")
sampler_pid=""

cleanup() {
  if [[ -n "$sampler_pid" ]]; then
    kill "$sampler_pid" >/dev/null 2>&1 || true
    wait "$sampler_pid" >/dev/null 2>&1 || true
  fi
  rm -f "$RSS_SAMPLES" "$MEASUREMENT_OUTPUT"
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

"${COMPOSE[@]}" build event-store >/dev/null
"${COMPOSE[@]}" up -d broker

created=false
for _ in $(seq 1 30); do
  if "${COMPOSE[@]}" exec -T broker rpk topic create secanod.int.rule-alerts UC5.SECANOD.alerts --partitions 1 >/dev/null 2>&1; then
    created=true
    break
  fi
  sleep 1
done
if [[ "$created" != true ]]; then
  echo "could not create the measurement topics on the fresh broker" >&2
  exit 1
fi

"${COMPOSE[@]}" up -d event-store gateway

gateway_pid=$(docker inspect --format '{{.State.Pid}}' secanod-api-gateway-gateway 2>/dev/null || true)
if [[ "$gateway_pid" =~ ^[0-9]+$ ]] && [[ "$gateway_pid" != "0" ]]; then
  (
    while true; do
      awk '/^VmRSS:/ {print $2}' "/proc/$gateway_pid/status" 2>/dev/null || true
      sleep 0.05
    done
  ) >"$RSS_SAMPLES" &
  sampler_pid=$!
fi

measure_status=0
"${COMPOSE[@]}" run --rm --no-deps \
  e2e-test python -m secanod_api_gateway.measure_a4_replay \
  --bootstrap broker:9092 \
  --count "$COUNT" >"$MEASUREMENT_OUTPUT" || measure_status=$?

if [[ -n "$sampler_pid" ]]; then
  kill "$sampler_pid" >/dev/null 2>&1 || true
  wait "$sampler_pid" >/dev/null 2>&1 || true
  sampler_pid=""
fi

if [[ "$measure_status" != 0 ]]; then
  cat "$MEASUREMENT_OUTPUT" >&2
  echo "A4 replay measurement failed; see the measurement output above" >&2
  exit "$measure_status"
fi

python3 - "$MEASUREMENT_OUTPUT" "$RSS_SAMPLES" <<'PY'
import json
import sys
from pathlib import Path

measurement_path = Path(sys.argv[1])
samples_path = Path(sys.argv[2])
result = json.loads(measurement_path.read_text(encoding="utf-8"))
samples = [int(line) for line in samples_path.read_text(encoding="utf-8").splitlines() if line.strip()]
if not samples:
    print("no Gateway RSS samples could be read from the measurement container process", file=sys.stderr)
    raise SystemExit(1)
midpoint = max(1, len(samples) // 2)
second_half = samples[midpoint:] or samples[-1:]
result["gateway_memory"] = {
    "rss_sample_count": len(samples),
    "rss_first_kib": samples[0],
    "rss_peak_kib": max(samples),
    "rss_last_kib": samples[-1],
    "rss_peak_growth_kib": max(samples) - samples[0],
    "rss_peak_first_half_kib": max(samples[:midpoint]),
    "rss_peak_second_half_kib": max(second_half),
    "rss_samples_kib": samples,
}
print(json.dumps(result, indent=2, sort_keys=True))
PY
