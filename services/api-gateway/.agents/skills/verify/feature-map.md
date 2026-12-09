# Feature map: secAnoD API Gateway

Rubric for `.claude/skills/verify/SKILL.md`. Keep this file identical to its copy in `.agents/skills/verify/`.
Base: 207bdf7 · App type: API or service

| ID | Feature | How to reach | Action | Expected result | Mutates | Source |
|---|---|---|---|---|---|---|
| F1 | Config check | `uv run python -m secanod_api_gateway --config config/poc.yaml --check-config` | run | exit 0 | no | README.md:40 |
| F2 | API boots, health | `GET http://127.0.0.1:19130/v1/health` | call after boot | 200 and `"status": "degraded"` (no Kafka or Event Store running) | no | README.md:41, README.md:44, src/secanod_api_gateway/service.py:291-304, tests/test_api.py:224-241 |
| F3 | Read configuration | `GET http://127.0.0.1:19130/v1/config` | call | 200; `"uc": "UC5"` and `api.read_only` is `true` | no | src/secanod_api_gateway/service.py:306-311, tests/test_api.py:229-234, config/poc.yaml:1, config/poc.yaml:29-30 |
| F4 | Anonymous writes rejected | `POST http://127.0.0.1:19130/v1/alerts {}` | call | 401 with detail `authentication required` | no | src/secanod_api_gateway/auth.py:58-63, src/secanod_api_gateway/auth.py:88-97, tests/test_api.py:244-250 |
| F5 | Alert relay and feedback end to end | `make e2e-test` | run | exit 0 (relayed ids, priorities and raw JSON checked; anonymous-write rejection and otherwise read-only writes checked; Event Store feedback storage, Gateway per-rule summary visibility and Engine-topic receipt checked) | yes: its own throw-away Redpanda broker and volume, removed on exit (scripts/e2e-compose.sh:32-36) | Makefile:15-16, scripts/e2e-compose.sh:38-40, README.md:53, src/secanod_api_gateway/e2e_check.py:109-210 |
| F6 | XAI report link end to end | `make e2e-test` | run | exit 0 (alert reads expose `xai_report_url`; each link returns the matching `XaiReportGenerated` envelope) | yes: same throw-away Compose objects as F5 | src/secanod_api_gateway/xai.py:63-100, src/secanod_api_gateway/xai_report_producer.py:19-24, src/secanod_api_gateway/e2e_check.py:134-145 |
