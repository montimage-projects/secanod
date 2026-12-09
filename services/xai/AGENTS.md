# AGENTS.md

## Commands
- Install: `make install` (`uv sync --frozen --python 3.11`; uv, Python 3.11 only; not pip)
- Test one: `uv run pytest tests/unit/test_llm.py::<test_name>`
- All tests: `make test` (unit + L0 end-to-end, no live LLM); `make ci` = `make lint` + `make test`, the checks CI runs
- Format: `make format` (ruff format + `ruff check --fix`)
- Hooks: `pre-commit run --files <changed files>` (trailing-whitespace, end-of-file-fixer, check-yaml, check-json, detect-private-key, check-toml, check-added-large-files, debug-statements, ruff, ruff-format, detect-secrets, actionlint); pre-commit is not in the uv dev group
- Run: `make demo` (writes `demo-out/`); `uv run secanod-xai explain <fixture file or dir> --out out`
- Live LLM test (opt-in): `XAI_RUN_LIVE_LLM_TEST=1 uv run pytest -m live tests/test_live_llm.py`

## Constraints
- Never: commit to or push `main` (branches and pull requests only); add use-case data, credentials or partner contact details (synthetic or public fixtures only); write a performance target that is not in the Grant Agreement or D1.1; bypass hooks with `--no-verify`
- Never: send UC data to an external LLM or set `XAI_ALLOW_EXTERNAL_LLM=true` (on-premises only, secAnoD-06)
- Never: touch Docker objects or host ports you did not create; this repo only builds the image `secanod-xai-poc:local` and binds no port (`127.0.0.1:8801` LLM and `127.0.0.1:9092` Kafka belong to other services)
- Ask first: adding a dependency (`uv.lock`), changing a Kafka topic name or a contract in `schemas/` (sibling repos rely on them), anything beyond the P1 POC scope in `tasks.md`

## Done when
- `make ci` and `pre-commit run --files <changed files>` pass
- `.agents/skills/verify/SKILL.md` has no FAIL row for the commit (F8 Kafka and F9 live LLM stay UNVERIFIED without those services)

## Read when needed
- Scope and contracts: `prd.md`, `architecture.md`, `integration-plan.md`, `schemas/README.md`
- Phase plan (P0 → P3) and what is POC vs MVP: `tasks.md`
- Why the POC is built this way: `docs/decisions.md`

## Token Efficiency
- Never re-read files you just wrote or edited. You know the contents.
- Never re-run commands to "verify" unless the outcome was uncertain.
- Don't echo back large blocks of code or file contents unless asked.
- Batch related edits into single operations. Don't make 5 edits when 1 handles it.
- Report results and blockers plainly.
- If a task needs 1 tool call, don't use 3.
