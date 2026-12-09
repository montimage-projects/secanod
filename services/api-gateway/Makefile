.PHONY: setup lint unit-test e2e-test test contracts clean-compose

setup:
	uv sync --frozen

lint:
	uv run ruff check .

unit-test:
	uv run pytest

contracts:
	uv run python scripts/export_contracts.py

e2e-test:
	bash scripts/e2e-compose.sh

test: unit-test e2e-test

clean-compose:
	docker compose -p secanod-api-gateway -f deploy/compose.yml down -v --remove-orphans
