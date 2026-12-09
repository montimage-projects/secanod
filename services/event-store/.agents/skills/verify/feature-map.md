# Feature map: secAnoD Event Store

Rubric for `.claude/skills/verify/SKILL.md`. Keep this file identical to its copy in `.agents/skills/verify/`.
Base: bfb5cfd · App type: API or service (Compose stack: QuestDB, Redpanda, API, ingest worker)

| ID | Feature | How to reach | Action | Expected result | Mutates | Source |
|---|---|---|---|---|---|---|
| F1 | Stack boots, health | `make compose-up`, then `GET http://127.0.0.1:19120/v1/health` | run, call after ready | exit 0; 200 and `{"status":"ok","backend":"questdb"}` | yes: creates this stack's containers, network and volume (removed in teardown) | README.md:23-24, Makefile:24-25, secanod_event_store/api.py:87-91 |
| F2 | Replay rule alerts | `uv run secanod-event-store-replay fixtures/d1_alerts.json` | run, then poll `GET /v1/alerts` up to 60 s | exit 0, prints `replayed 5 messages to secanod.int.rule-alerts`; `count` reaches 5 | yes: local stack only | README.md:30, secanod_event_store/replay.py:44-52, fixtures/d1_alerts.json, tests/e2e/test_poc_path.py:166-167 |
| F3 | Duplicate replay adds no rows | the same command again | run; read `GET /v1/alerts` after F4 passed | exit 0; `count` is still 5 | yes: local stack only | README.md:27, README.md:31, tests/e2e/test_poc_path.py:168-173 |
| F4 | Replay detections | `uv run secanod-event-store-replay fixtures/detections.json --topic secanod.int.detections` | run, then poll `GET /v1/detections` up to 60 s | exit 0; `count` reaches 1 | yes: local stack only | README.md:32, fixtures/detections.json, tests/e2e/test_poc_path.py:175-178 |
| F5 | Alert search by entity | `GET http://127.0.0.1:19120/v1/alerts?entity=192.0.2.20` | call | 200 and `count` 3 | no | README.md:33, tests/e2e/test_poc_path.py:184-185 |
| F6 | Alert stats | `GET http://127.0.0.1:19120/v1/stats?bucket=hour&group=rule,priority` | call | 200; `bucket` `hour`, `groups` `["rule","priority"]`, `count` ≥ 1 | no | README.md:34, secanod_event_store/api.py:197-211 |
| F7 | Window write | `PUT http://127.0.0.1:19120/v1/windows/192.0.2.20` with the README body | call | 200 and `{"entity":"192.0.2.20","written":1}` | yes: local stack only | README.md:47-49, secanod_event_store/api.py:259-268, tests/e2e/test_poc_path.py:253-255 |
| F8 | Window read | `GET http://127.0.0.1:19120/v1/windows/192.0.2.20` | poll up to 30 s | 200; `count` 1 and `items[0].features` `{"events":3}` | no | README.md:50, tests/e2e/test_poc_path.py:260-267 |
| F9 | Baseline write | `PUT http://127.0.0.1:19120/v1/baselines/192.0.2.20/netflow` with the README body | call | 200 and `{"entity":"192.0.2.20","signal":"netflow","version":1,"status":"training","written":1}` | yes: local stack only | README.md:56-58, secanod_event_store/api.py:227-252, tests/e2e/test_poc_path.py:285-287 |
| F10 | Baseline lifecycle read | `PUT http://127.0.0.1:19120/v1/baselines/192.0.2.20/netflow` with `status` `active`, a later `versionTime`, no `rareEvents`; then `GET http://127.0.0.1:19120/v1/baselines/192.0.2.20/netflow?status=active` | call, poll up to 30 s | write returns version 2; read returns version 2, status `active` and the version-1 synthetic rare-event set | yes: local stack only | README.md:59, secanod_event_store/api.py:213-225, tests/e2e/test_poc_path.py:297-314 |
| F11 | Unknown alert | `GET http://127.0.0.1:19120/v1/alerts/verify-unknown` | call | 404 and `{"detail":"alert not found"}` | no | secanod_event_store/api.py:107-112 |
| F12 | POC path end to end, including historic import search | `make e2e-test` (after teardown) | run | exit 0, `3 passed` | yes: its own Compose stack, removed on exit | Makefile:14-15, README.md:84-88, tests/e2e/test_poc_path.py |
