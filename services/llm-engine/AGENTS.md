# AGENTS.md

## Commands
- Install: `uv sync --python 3.11 --extra dev` (uv, Python 3.11 only; dev tools are the `dev` extra, not a dependency group)
- Run: `uv run secanod-llm-engine --help` (`train`, `detect`, `benchmark`, `generate-rule`, `normalize-mmt`; examples in README "POC quick start")
- Test one: `uv run pytest tests/test_rules.py::<test_name>`
- All tests: `make test` (MMT compile/fire tests skip unless the `secanod-llm-engine-mmt-ocpp:poc` image is built: README "Rule generation")
- End-to-end: `make e2e` (golden-set benchmark with the mock LLM, rule generation)
- Lint: `make lint` (ruff, `scripts/check_contracts.py`, detect-secrets) and `uv run ruff format --check src tests`
- Hooks: `uv run pre-commit run --all-files`

## Constraints
- Never: commit to or push `main` (branches and pull requests only); add use-case data, credentials or partner contact details (public or synthetic fixtures only); write a performance target that is not in the Grant Agreement or D1.1; bypass hooks with `--no-verify`
- Never: send UC data to an LLM endpoint outside the premises (secAnoD-06); `--live-llm` and `make test-live` only when asked
- Never: touch Docker objects you did not create; this repo's images and containers use the prefix `secanod-llm-engine-`, `--network none` and no host ports
- Ask first: adding a dependency (`uv.lock`), changing a topic name (`secanod.int.*`) or a schema in `schemas/` (peers rely on them), anything beyond the P1 POC scope in `tasks.md`

## Done when
- `make lint`, `uv run ruff format --check src tests` and `make test` pass (the checks CI runs), and so does `uv run pre-commit run --all-files`
- `.agents/skills/verify/SKILL.md` ends `VERIFY PASS` for the commit (`PARTIAL` with only F9 unverified when the MMT image is not built)

## Read when needed
- Scope and contracts: `prd.md`, `architecture.md`, `integration-plan.md`, `tasks.md`
- Why the POC is built this way: `docs/decisions.md`; benchmark evidence: `docs/poc-report.md`

## Token Efficiency
- Never re-read files you just wrote or edited. You know the contents.
- Never re-run commands to "verify" unless the outcome was uncertain.
- Don't echo back large blocks of code or file contents unless asked.
- Batch related edits into single operations. Don't make 5 edits when 1 handles it.
- Report results and blockers plainly.
- If a task needs 1 tool call, don't use 3.
