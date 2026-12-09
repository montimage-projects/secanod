# secanod-xai

**XAI Module** — a subcomponent of **secAnoD** (AI-based Attack (Anomaly) Detection, SECASSURED task T4.3, Montimage).

> Status: proof-of-concept implementation. Fixtures are synthetic or derived from public data.

## What it is

The part of secAnoD that makes each alert understandable and actionable. For every alert it performs root-cause analysis and writes a natural-language explanation with five elements: (1) what is anomalous, (2) why it matters, (3) the key contributing signals, (4) correlation with related alerts, (5) a suggested next step or playbook reference when available. When the LLM is unreachable it produces a short template-based explanation locally. It also produces the events and knowledge-graph data that secAnoD sends to SecOpsTwin [FACT: Arch § 5.9; D1.1 secAnoD-02, -03].


## POC quick start

The POC consumes mmt-security STIX 2.1 rule alerts and LLM Detection Engine O5 detection envelopes, builds evidence, selects a simple temporal root cause, produces the configurable five-element explanation, writes JSON and HTML reports, and publishes report envelopes on the `secanod.int.xai` abstraction. In L0 the bus and API Gateway lookup are explicit in-memory stubs; Kafka adapters are present for the documented topics. When `event_store.base_url` is configured, related alerts and detection/alert history are also read from the documented Event Store API.

Requirements: Python 3.11 via `uv` (or the Dockerfile).

```bash
make install          # create .venv and install locked dependencies
make test             # lint-equivalent test command: unit + L0 end-to-end, no live LLM
make ci               # ruff + tests
make demo             # run the D1-inspired A1-A4 fixtures; writes demo-out/
```

Useful direct commands:

```bash
uv run secanod-xai demo --out demo-out
uv run secanod-xai explain tests/fixtures/d1/a3 --out out
uv run secanod-xai explain tests/fixtures/o5-detection.json --out out
XAI_KAFKA_BOOTSTRAP_SERVERS=127.0.0.1:9092 uv run secanod-xai serve
```

`serve` consumes `secanod.int.rule-alerts` and `secanod.int.detections` and publishes `secanod.int.xai`. No Kafka container is required for `make test` or `make demo`.

Kafka consumer poll contract: the consumer thread stays dedicated to polling and never waits for report generation. Messages are handed to one bounded in-process worker queue (`kafka.processing_queue_size`, default 1) processed by `kafka.report_workers` worker threads (default 4); when that queue is full, the assigned input partitions are paused while polling continues, and they are resumed when backlog space returns. In `llm` mode, `llm.max_concurrent_requests` (default 1) bounds simultaneous model requests independently of the worker count. Automatic offset commits are disabled. A valid alert offset is committed only after its report publication has been confirmed; a malformed input is logged, dropped and committed because no report can be produced from it. Because workers can finish out of order, each input partition tracks contiguous successful positions and never commits a newer offset across a missing or failed earlier one. A valid processing or publication failure therefore leaves that offset and later offsets uncommitted for redelivery after restart; publication order is not input order when more than one worker is configured, and exactly-once publication is not guaranteed. Set `kafka.report_workers: 1` where strict input-order publication is required. Completed committable positions are coalesced to the newest safe position per input partition before each commit batch so a burst does not need one broker commit request for every alert. Shutdown drains the bounded in-flight backlog before closing the consumer. `max.poll.interval.ms` is not overridden, so the client default applies while continued polling keeps the consumer inside that contract. No Kafka topic or message contract changes.

When Event Store correlation is enabled, repeated time/entity searches reuse a bounded cache: one superset is fetched per entity, record kind, use case and `related_window_seconds`-sized time block, exact alert windows are filtered locally from that superset, and entries expire after `event_store.cache_ttl_seconds` (default 5; zero disables caching). A superset that reaches the configured history limit is not cached because it may be truncated, so report content and citations keep the same exact-window selection semantics without adding an Event Store API.

Template-mode service-time benchmarking uses the deterministic synthetic harness documented in `docs/benchmarking.md`; it compares revisions without Kafka or use-case data and defines no performance target.

### Operator ratings

An operator can rate a generated report as `sufficient` or `not-sufficient`, optionally with free-text feedback. Ratings are collected in an append-only local JSONL file and exported as CSV or JSON:

```bash
uv run secanod-xai explain tests/fixtures/d1/a3 --out out
uv run secanod-xai rate out/report--b4043bda74eadf9ddf4e4504d8be4da79c211b6d.json \
  --operator-id operator-1 --rating sufficient --comment "ready to act" --store out/ratings.jsonl
uv run secanod-xai export-ratings --store out/ratings.jsonl --out out/ratings.csv
uv run secanod-xai export-ratings --store out/ratings.jsonl --out out/ratings.json --format json
```

### Configuration

Defaults live in `config/secanod-xai.yaml`; use `--config`, `XAI_CONFIG_FILE`, or environment variables. An explicit `--config` path must exist; a missing path is an error rather than a silent fallback to defaults. Safe defaults use template mode and no Kafka bootstrap servers.

| Variable | Meaning | Default |
|---|---|---|
| `XAI_UC` | use-case label written into reports | `UC5` |
| `XAI_INSTANCE` | instance suffix in `eventSource` | `local` |
| `XAI_MODE` | `template` or `llm` | `template` |
| `XAI_RELATED_WINDOW_SECONDS` | related-alert/history time window | `300` |
| `XAI_RELATED_ALERT_LIMIT` | maximum newest related alerts embedded in one report; the correlation summary keeps the total count | `50` |
| `XAI_REPORT_MAX_BYTES` | serialized report byte budget checked before produce | `1048576` |
| `XAI_LLM_BASE_URL` | OpenAI-compatible base URL | `http://127.0.0.1:8801/v1` |
| `XAI_LLM_MODEL` | model name | `montimage-dgx-spark` |
| `XAI_LLM_TIMEOUT_SECONDS` | LLM request timeout before fallback | `10` |
| `XAI_ALLOW_EXTERNAL_LLM` | allow non-loopback/private LLM endpoints | `false` |
| `XAI_LLM_ANONYMIZE_EXTERNAL` | pseudonymise external LLM payload identifiers and aggregate timestamps | `false` |
| `XAI_LLM_MAX_CONCURRENT_REQUESTS` | maximum simultaneous model requests in `llm` mode, independent of report worker count | `1` |
| `XAI_LLM_ALLOWED_ONPREM_ENDPOINTS` | comma-separated exact hostnames, IP addresses, or CIDR ranges approved as on-prem LLM endpoints | empty |
| `XAI_EVENT_STORE_BASE_URL` | Event Store API base URL; empty keeps memory-only L0 behavior | empty |
| `XAI_EVENT_STORE_TIMEOUT_SECONDS` | Event Store request timeout before local degradation | `5` |
| `XAI_EVENT_STORE_HISTORY_LIMIT` | maximum stored alerts/detections requested per entity search | `50` |
| `XAI_EVENT_STORE_CACHE_TTL_SECONDS` | maximum age of a cached entity-search superset; `0` disables caching | `5` |
| `XAI_KAFKA_BOOTSTRAP_SERVERS` | Kafka bootstrap servers for `serve` | empty |
| `XAI_KAFKA_PROCESSING_QUEUE_SIZE` | maximum input messages waiting for report workers before input partitions are paused | `1` |
| `XAI_KAFKA_REPORT_WORKERS` | report worker threads processing the bounded handoff queue | `4` |
| `XAI_RULE_ALERTS_TOPIC`, `XAI_DETECTIONS_TOPIC`, `XAI_XAI_TOPIC` | input/output topic names | documented `secanod.int.*` names |
| `XAI_RULE_CATALOGUE`, `XAI_ELEMENT_POLICY`, `XAI_PLAYBOOK_CATALOGUE` | catalogue/policy file overrides | files under `config/` |

When serialized JSON exceeds `XAI_REPORT_MAX_BYTES`, or Kafka rejects it with `MSG_SIZE_TOO_LARGE`, the service reduces evidence and correlation detail, marks the report with `payload.degraded=true` and `degradationReason`, validates it against the unchanged O3 schema, and publishes it to the unchanged `secanod.int.xai` topic. If publication fails for another reason the per-alert failure is counted in `XaiService.failure_count` and written to stderr with the running count.

Playbook references come from the metadata-only catalogue in `config/playbook-catalogue.yaml`, derived from the public `Montimage/ai4soar` playbook templates at the pinned upstream commit recorded in the catalogue (Apache-2.0); executable CACAO content is not vendored here. O5 detections use their `mitre` techniques directly. mmt-security rule alerts use explicit `mitre` metadata in `config/rule-catalogue.yaml`; exact technique matches are tried before the parent technique, matching the public AI4SOAR loader behavior. When no mapping exists, `nextStep.playbookRef` remains `null`, `reasonIfNone` explains why, and the service writes the same reason to stderr.

External LLM endpoints are refused unless both `XAI_ALLOW_EXTERNAL_LLM=true` and `XAI_LLM_ANONYMIZE_EXTERNAL=true`. Approved on-prem endpoints outside loopback/private/link-local ranges can be listed in `llm.allowed_onprem_endpoints` or `XAI_LLM_ALLOWED_ONPREM_ENDPOINTS` as exact hostnames, IP addresses, or CIDR ranges (for example `100.64.0.0/10`); the list is empty by default, does not resolve DNS, and endpoints outside it remain refused unless both external-LLM flags are set. When enabled for an approved external endpoint, alert identifiers, use-case labels, network addresses, asset identifiers and similar payload values are replaced with per-request pseudonyms, and evidence timestamps are sent as relative seconds; on-premises loopback/private or configured on-prem endpoints are unchanged. The optional live LLM test is disabled by default and can be run explicitly with:

```bash
XAI_RUN_LIVE_LLM_TEST=1 uv run pytest -m live tests/test_live_llm.py
```

Docker image:

```bash
docker build -t secanod-xai-poc:local .
docker run --rm secanod-xai-poc:local --help
```

## License

Apache-2.0, see [LICENSE](LICENSE).

## Acknowledgment

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/eu-funded-neg.png">
  <img src="docs/images/eu-funded-pos.png" alt="Funded by the European Union" width="320">
</picture>

secAnoD is developed by Montimage within the SECASSURED project.

Funded by the European Union. Views and opinions expressed are however those of the author(s) only and do not necessarily reflect those of the European Union or the European Cybersecurity Industrial, Technology and Research Competence Centre. Neither the European Union nor the granting authority can be held responsible for them.
