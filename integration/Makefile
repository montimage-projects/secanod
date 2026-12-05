COMPOSE ?= docker compose
SECANOD_SRC ?= ../../int-src
SECANOD_INT_TEST_API_KEY ?= integration-test-only-not-a-secret
GATEWAY_AUTH_KEY_HASH ?= $(shell python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' '$(SECANOD_INT_TEST_API_KEY)')
GATEWAY_AUTH_KEYS_JSON ?= [{"name":"integration-operator","role":"operator","api_key_hash":"$(GATEWAY_AUTH_KEY_HASH)"}]
export SECANOD_SRC
export SECANOD_INT_TEST_API_KEY
export GATEWAY_AUTH_KEYS_JSON
export PYTEST_DISABLE_PLUGIN_AUTOLOAD := 1

.PHONY: up test down build

build:
	$(COMPOSE) -f compose.yaml build

up:
	$(COMPOSE) -f compose.yaml up -d --build --wait

test:
	uv run --with-requirements tests/requirements.txt pytest -vv tests

down:
	$(COMPOSE) -f compose.yaml down -v --remove-orphans
