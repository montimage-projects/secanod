# AGENTS.md

## Commands
- Install: `uv sync --locked` (uv, Python 3.11–3.12; not pip)
- Run locally: `make compose-up` (QuestDB, Redpanda, API, ingest worker), then `curl http://127.0.0.1:19120/v1/health`; stop with `make compose-down` (also deletes the local QuestDB volume)
- Replay fixtures: `uv run secanod-event-store-replay fixtures/d1_alerts.json` (detections: `fixtures/detections.json --topic secanod.int.detections`)
- Import historic-alert fixture: `uv run secanod-event-store-import fixtures/archives/mmt-security.csv --priority high`
- Test one: `uv run pytest tests/unit/test_api.py::<test_name>`
- Unit tests: `make unit-test`
- All tests: `make test` (install, unit tests, Compose end-to-end; needs Docker)
- Helm backup/restore drill: `make helm-e2e-test` (needs Docker, kind, kubectl and helm; uses only `127.0.0.1:19120`)
- Lint: `make lint` (ruff check, ruff format --check, secret scan)
- Hooks: `uv run pre-commit run --all-files` (ruff, ruff-format, secret scan, gitleaks, actionlint, file checks)

## Constraints
- Never: commit to or push `main` (branches and pull requests only); add use-case data, credentials or partner contact details (synthetic fixtures only); write a performance target that is not in the Grant Agreement or D1.1; bypass hooks with `--no-verify`
- Never: touch Docker objects or host ports you did not create; this stack uses the prefix `secanod-event-store-` and only `127.0.0.1:19120-19123`
- Ask first: adding a dependency (`uv.lock`); changing a Kafka topic name, a message schema (`schemas/*.schema.json`), the DDL (`schemas/tables.sql`) or the REST contract (`openapi.yaml`), since sibling services rely on them; anything beyond the P1 POC scope (baselines, feedback, training extracts, retention, backups, auth, edge backends)

## Done when
- `make lint`, `uv run pre-commit run --all-files` and `make test` pass (the checks CI runs)
- `.agents/skills/verify/SKILL.md` ends `VERIFY PASS` for the commit

## Read when needed
- Scope and contracts: `prd.md`, `architecture.md`, `integration-plan.md`, `verification-plan.md`
- Why the POC is built this way: `docs/decisions.md`; POC results: `docs/poc-report.md`
- How to contribute (PR flow, license): `CONTRIBUTING.md`

## Token Efficiency
- Never re-read files you just wrote or edited. You know the contents.
- Never re-run commands to "verify" unless the outcome was uncertain.
- Don't echo back large blocks of code or file contents unless asked.
- Batch related edits into single operations. Don't make 5 edits when 1 handles it.
- Report results and blockers plainly.
- If a task needs 1 tool call, don't use 3.
