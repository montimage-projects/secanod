.PHONY: install lint unit-test e2e-test helm-e2e-test test check compose-up compose-down clean

install:
	uv sync --locked

lint:
	uv run ruff check .
	uv run ruff format --check .
	python3 scripts/check_secrets.py

unit-test:
	uv run pytest tests/unit

e2e-test:
	uv run pytest tests/e2e -s

helm-e2e-test:
	bash scripts/e2e-helm.sh

test: install unit-test e2e-test

check: lint test

compose-up:
	docker compose -f docker-compose.yml up -d --build

compose-down:
	docker compose -f docker-compose.yml down -v

clean: compose-down
