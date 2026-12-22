COMPOSE ?= docker compose
PROBE_EVENTS ?= 1
ifeq ($(PROBE_EVENTS),1)
COMPOSE_FILES = -f compose.yaml -f compose.probe-events.yaml
COMPOSE_PROFILES = --profile probe-events
else ifeq ($(PROBE_EVENTS),0)
COMPOSE_FILES = -f compose.yaml -f compose.synthetic-events.yaml
COMPOSE_PROFILES =
else
$(error PROBE_EVENTS must be 0 or 1)
endif
SECANOD_SRC ?= ../../int-src
SECANOD_INT_TEST_API_KEY ?= integration-test-only-not-a-secret
GATEWAY_AUTH_KEY_HASH ?= $(shell python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' '$(SECANOD_INT_TEST_API_KEY)')
GATEWAY_AUTH_KEYS_JSON ?= [{"name":"integration-operator","role":"operator","api_key_hash":"$(GATEWAY_AUTH_KEY_HASH)"}]
export SECANOD_SRC
export SECANOD_INT_TEST_API_KEY
export GATEWAY_AUTH_KEYS_JSON
export PYTEST_DISABLE_PLUGIN_AUTOLOAD := 1

.PHONY: up test test-probe-events test-delivery-gate down build

build:
	$(COMPOSE) $(COMPOSE_PROFILES) $(COMPOSE_FILES) build

up:
	$(COMPOSE) $(COMPOSE_PROFILES) $(COMPOSE_FILES) up -d --build --wait --remove-orphans

test:
	uv run --with-requirements tests/requirements.txt pytest -vv tests

test-probe-events:
	$(MAKE) up PROBE_EVENTS=1
	$(MAKE) test PROBE_EVENTS=1

# Slow, self-contained: runs in its own Compose project, no `make up` needed.
test-delivery-gate:
	SECANOD_INT_GATE_TEST=1 uv run --with-requirements tests/requirements.txt pytest -vv -s tests/test_probe_events_gate.py

down:
	$(COMPOSE) --profile probe-events --profile synthetic-events -f compose.yaml -f compose.probe-events.yaml -f compose.synthetic-events.yaml down -v --remove-orphans
