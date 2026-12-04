COMPOSE ?= docker compose
SECANOD_SRC ?= /home/montimage/workspace/secassured/int-src
export SECANOD_SRC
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
