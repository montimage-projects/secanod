# Contributing

Thanks for helping with the secAnoD Event Store. Commands, constraints and the "done" checklist live in [AGENTS.md](AGENTS.md); this page covers only what a human contributor needs on top.

## Set up

You need [uv](https://docs.astral.sh/uv/), Python 3.11 or 3.12, and Docker with the Compose plugin for the end-to-end test.

```bash
uv sync --locked
uv run pre-commit install
```

## Hooks

`pre-commit` runs ruff (lint and format), the repo's secret scan, gitleaks, actionlint and basic file checks on every commit. Run them on the whole tree with:

```bash
uv run pre-commit run --all-files
```

Do not bypass them with `--no-verify`.

## Tests

```bash
make lint        # ruff check, ruff format --check, secret scan
make unit-test   # unit and contract tests
make test        # install + unit tests + Compose end-to-end test (needs Docker)
```

The Compose stack uses only objects prefixed `secanod-event-store-` and host ports `127.0.0.1:19120-19123`; `make compose-down` removes it, including the local QuestDB volume.

## Verify end to end

Before you open a pull request, run the verify skill in [.agents/skills/verify/SKILL.md](.agents/skills/verify/SKILL.md). It boots the Compose stack, replays the synthetic fixtures and drives every feature in its feature map; the run must end with `VERIFY PASS`.

## Pull requests

1. Branch from `main` (`feat/…`, `fix/…`, `docs/…`, `chore/…`); never commit to `main` directly.
2. Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.
3. Keep each pull request to one change, add tests for it, and add a line under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).
4. Open the pull request against `main` and fill in the template. CI must pass and a maintainer must approve before merge.
5. Ask first (in an issue) before adding a dependency, changing a Kafka topic name, a message schema, the DDL or the REST contract, or adding anything beyond the P1 POC scope.

Use synthetic fixtures only: never commit use-case data, credentials or partner contact details. Report security issues privately as described in [SECURITY.md](SECURITY.md), not in public issues. All participants follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

This project is licensed under [Apache-2.0](LICENSE). By contributing, you agree that your contributions are licensed under the same license (inbound = outbound, Apache-2.0 section 5).
