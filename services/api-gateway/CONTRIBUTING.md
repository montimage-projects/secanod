# Contributing

Thanks for helping with the secAnoD API Gateway. Commands, constraints and the "done" checklist live in [AGENTS.md](AGENTS.md); this page covers only what a human contributor needs on top.

## Set up

You need [uv](https://docs.astral.sh/uv/), Python 3.12 or 3.13, and Docker for the end-to-end test.

```bash
uv sync --frozen
uv run pre-commit install
```

## Hooks

`pre-commit` runs ruff (lint and format), gitleaks, shellcheck, actionlint and basic file checks on every commit. Run them on the whole tree with:

```bash
uv run pre-commit run --all-files
```

Do not bypass them with `--no-verify`.

## Tests

```bash
make unit-test   # unit and STIX contract tests
make test        # unit tests + Compose end-to-end test (needs Docker)
uv run python scripts/export_contracts.py --check   # generated contracts are current
```

If you change the configuration model or the API, regenerate `docs/config-schema.json` and `docs/openapi-v1.yaml` with `make contracts`; never edit them by hand.

## Verify end to end

Before you open a pull request for a gateway change, run the verify skill in [.agents/skills/verify/SKILL.md](.agents/skills/verify/SKILL.md). It boots the gateway and drives every feature in its feature map; the run must end with `VERIFY PASS`.

## Pull requests

1. Branch from `main` (`feat/…`, `fix/…`, `docs/…`, `chore/…`); never commit to `main` directly.
2. Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.
3. Keep each pull request to one change, add tests for it, and add a line under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).
4. Open the pull request against `main` and fill in the template. CI must pass and a maintainer must approve before merge.
5. Ask first (in an issue) before adding a dependency, changing a Kafka topic name or the STIX alert contract, or enabling anything beyond the read-only POC.

Report security issues privately as described in [SECURITY.md](SECURITY.md), not in public issues. All participants follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

This project is licensed under [Apache-2.0](LICENSE). By contributing, you agree that your contributions are licensed under the same license (inbound = outbound, Apache-2.0 section 5).
