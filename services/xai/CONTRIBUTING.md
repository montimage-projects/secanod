# Contributing

Thanks for helping with the secAnoD XAI Module. Commands, constraints and the "done" checklist live in [AGENTS.md](AGENTS.md); this page covers only what a human contributor needs on top.

## Set up

You need [uv](https://docs.astral.sh/uv/) and Python 3.11 (`requires-python = ">=3.11,<3.12"`), plus [pre-commit](https://pre-commit.com/) (it is not in the uv dev group).

```bash
make install          # uv sync --frozen --python 3.11
pre-commit install
```

## Hooks

`pre-commit` runs ruff (lint and format), detect-secrets and the basic file checks listed in `.pre-commit-config.yaml` on every commit. Run them on your changed files with:

```bash
pre-commit run --files <changed files>
```

Do not bypass them with `--no-verify`.

## Tests

```bash
make test             # unit + L0 end-to-end tests, no live LLM
make ci               # ruff + tests, the checks CI runs
```

The live LLM test is opt-in and needs the on-premises endpoint: `XAI_RUN_LIVE_LLM_TEST=1 uv run pytest -m live tests/test_live_llm.py`.

## Verify end to end

Before you open a pull request, run the verify skill in [.agents/skills/verify/SKILL.md](.agents/skills/verify/SKILL.md). It drives every CLI feature in its feature map; no row may end `FAIL` (the Kafka and live-LLM rows stay `UNVERIFIED` without those services).

## Pull requests

1. Branch from `main` (`feat/…`, `fix/…`, `docs/…`, `chore/…`); never commit to `main` directly.
2. Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.
3. Keep each pull request to one change, add tests for it, and add a line under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).
4. Open the pull request against `main` and fill in the template. CI must pass and a maintainer must approve before merge.
5. Ask first (in an issue) before adding a dependency, changing a Kafka topic name or a contract in `schemas/`, or adding anything beyond the P1 POC scope in [tasks.md](tasks.md).

Use only synthetic or public test data. Report security issues privately as described in [SECURITY.md](SECURITY.md), not in public issues. All participants follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

This project is licensed under [Apache-2.0](LICENSE). By contributing, you agree that your contributions are licensed under the same license (inbound = outbound, Apache-2.0 section 5).
