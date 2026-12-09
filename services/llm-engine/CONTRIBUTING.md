# Contributing

Thanks for helping with the secAnoD LLM Detection Engine. This file covers setup, checks and the pull request flow.

## Setup

You need Python 3.11 and [uv](https://docs.astral.sh/uv/).

```sh
uv sync --python 3.11 --extra dev
uv run pre-commit install
```

## Hooks

`pre-commit` runs on every commit: ruff (lint with `--fix`), ruff-format, detect-secrets, and file checks (end of file, trailing whitespace, YAML/JSON/TOML, large files, debug statements). Run them on the whole tree with:

```sh
uv run pre-commit run --all-files
```

Never bypass the hooks with `--no-verify`. If detect-secrets flags a false positive, say so in the pull request.

## Tests

```sh
make test     # unit tests, golden-set end-to-end benchmark with the mock LLM, rule tests
make e2e      # end-to-end tests only
make lint     # ruff, contract fixtures, detect-secrets
uv run ruff format --check src tests
```

The MMT compile and fire tests skip unless the `secanod-llm-engine-mmt-ocpp:poc` image is built (see README, "Rule generation"). `make test-live` uses a real LLM endpoint and is optional.

Tests use only public or synthetic fixtures. Never add use-case data, credentials or partner contact details.

## Verify before you commit

Follow `.agents/skills/verify/SKILL.md`. It runs every CLI feature in its feature map with the mock LLM and ends with a `VERIFY` line for the commit.

## Pull requests

1. Branch from `main`; never push to `main` directly.
2. Keep each pull request to one change, with tests for new behaviour.
3. Run the hooks, `make lint` and `make test`; CI runs the same checks plus static analysis (semgrep, gitleaks, osv-scanner).
4. Ask in an issue first before adding a dependency, changing a topic name (`secanod.int.*`) or a schema in `schemas/`, or going beyond the P1 POC scope in `tasks.md`.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0 ([LICENSE](LICENSE)), the same license as the project (inbound = outbound).
