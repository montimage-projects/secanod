# AGENTS.md

## Commands
- Install: `uv sync --frozen` (uv, Python 3.12–3.13; not pip)
- Run locally: `uv run python -m secanod_api_gateway --config config/poc.yaml --host 127.0.0.1 --port 19130` (check config first with `--check-config`)
- Test one: `uv run pytest tests/test_api.py::<test_name>`
- Unit tests: `make unit-test`
- All tests: `make test` (unit tests + Compose end-to-end; needs Docker)
- Lint and hooks: `uv run pre-commit run --all-files` (ruff, ruff-format, gitleaks, shellcheck, actionlint)
- Contracts: `make contracts` regenerates `docs/config-schema.json` and `docs/openapi-v1.yaml`; CI checks them with `uv run python scripts/export_contracts.py --check`

## Constraints
- Never: commit to or push `main` (branches and pull requests only); edit `docs/config-schema.json` or `docs/openapi-v1.yaml` by hand; add use-case data, credentials or partner contact details (synthetic or public fixtures only); write a performance target that is not in the Grant Agreement or D1.1; bypass hooks with `--no-verify`
- Never: touch Docker objects or host ports you did not create; this stack uses the prefix `secanod-api-gateway-` and only `127.0.0.1:19130`
- Ask first: adding a dependency (`uv.lock`), changing a Kafka topic name or the STIX alert contract (peers rely on them), enabling anything beyond the read-only POC (feedback, auth, detections, config writes)

## Done when
- `uv run pre-commit run --all-files`, `uv run python scripts/export_contracts.py --check` and `make test` pass (the checks CI runs)
- `.agents/skills/verify/SKILL.md` ends `VERIFY PASS` for the commit

## Read when needed
- Scope and contracts: `prd.md`, `architecture.md`, `integration-plan.md`
- Why the POC is built this way: `docs/decisions.md`
- How to contribute (PR flow, license): `CONTRIBUTING.md`

## Token Efficiency
- Never re-read files you just wrote or edited. You know the contents.
- Never re-run commands to "verify" unless the outcome was uncertain.
- Don't echo back large blocks of code or file contents unless asked.
- Batch related edits into single operations. Don't make 5 edits when 1 handles it.
- Report results and blockers plainly.
- If a task needs 1 tool call, don't use 3.
