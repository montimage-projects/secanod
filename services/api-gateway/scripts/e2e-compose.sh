#!/usr/bin/env bash
set -euo pipefail

PROJECT=secanod-api-gateway
BASE_COMPOSE=(docker compose -p "$PROJECT" -f deploy/compose.yml)

"${BASE_COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true

OPERATOR_KEY=secanod-api-gateway-e2e-operator-key
ADMIN_KEY=secanod-api-gateway-e2e-admin-key
key_hash() {
  printf '%s' "$1" | sha256sum | awk '{print $1}'
}
OPERATOR_KEY_HASH=$(key_hash "$OPERATOR_KEY")
ADMIN_KEY_HASH=$(key_hash "$ADMIN_KEY")

OVERRIDE=$(mktemp "${TMPDIR:-/tmp}/secanod-api-gateway-compose-override.XXXXXX.yml")
cat >"$OVERRIDE" <<YAML
services:
  gateway:
    environment:
      SECANOD_GW_API__FEEDBACK: "true"
      SECANOD_GW_API__AUTH__KEYS: '[{"name":"e2e-operator","role":"operator","api_key_hash":"${OPERATOR_KEY_HASH}"},{"name":"e2e-admin","role":"admin","api_key_hash":"${ADMIN_KEY_HASH}"}]'
  e2e-test:
    environment:
      EVENT_STORE_URL: http://event-store:8000
      FEEDBACK_OPERATOR_KEY: ${OPERATOR_KEY}
      FEEDBACK_ADMIN_KEY: ${ADMIN_KEY}
YAML
COMPOSE=(docker compose -p "$PROJECT" -f deploy/compose.yml -f "$OVERRIDE")

cleanup() {
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -f "$OVERRIDE"
}
trap cleanup EXIT

"${COMPOSE[@]}" build
"${COMPOSE[@]}" up -d broker event-store secaisoar-stub gateway fixture-producer xai-report-producer
"${COMPOSE[@]}" run --rm e2e-test
