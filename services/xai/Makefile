.PHONY: install lint format test ci docker-build demo clean

install:
	uv sync --frozen --python 3.11

lint:
	uv run ruff check .

format:
	uv run ruff format .
	uv run ruff check --fix .

test:
	uv run pytest -m "not live"

ci: lint test

docker-build:
	docker build -t secanod-xai-poc:local .

demo:
	uv run secanod-xai demo --out demo-out

clean:
	rm -rf demo-out .pytest_cache .ruff_cache .coverage htmlcov dist build src/*.egg-info
