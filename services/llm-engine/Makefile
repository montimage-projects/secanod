.PHONY: install lint test test-live e2e image clean

install:
	uv sync --extra dev

lint:
	uv run ruff check src tests scripts
	uv run python scripts/check_contracts.py
	uv run detect-secrets-hook --baseline .secrets.baseline $$(git ls-files)

test:
	uv run pytest

test-live:
	SECANOD_RUN_LIVE_LLM=1 uv run pytest -m live_llm

e2e:
	uv run pytest tests/test_poc_e2e.py tests/test_rules.py

image:
	docker build -t secanod-llm-engine:poc .

clean:
	rm -rf .pytest_cache .ruff_cache build dist htmlcov .coverage
	find src tests -type d -name __pycache__ -prune -exec rm -rf {} +
