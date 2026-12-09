# secanod-event-store

**Event Store** — the secAnoD subcomponent that keeps time-stamped detection memory: rule alerts, engine detections, sliding detection windows, baselines and operator feedback. secAnoD is Montimage's AI-based attack/anomaly detection service in SECASSURED T4.3.

Status: **P0/P1 POC implementation**. The design and phased plan remain in [architecture.md](architecture.md), [prd.md](prd.md), [tasks.md](tasks.md), [integration-plan.md](integration-plan.md) and [verification-plan.md](verification-plan.md). Implementation decisions are in [docs/decisions.md](docs/decisions.md); the POC report is [docs/poc-report.md](docs/poc-report.md).

## What the POC does

- Runs QuestDB and a single-node Kafka-compatible broker (Redpanda) in Docker Compose.
- Consumes `secanod.int.rule-alerts` and, when enabled, `secanod.int.detections` with an idempotent Python ingest worker (`STIX id` / envelope `eventId`).
- Creates the schema v1 tables of architecture.md §4, including the MVP tables, but only exposes the POC API subset.
- Exposes FastAPI endpoints: health, alert search/get, detection search, stats, related alerts, `GET/PUT /v1/windows/{entity}`, `GET/PUT /v1/baselines/{entity}/{signal}`, feedback submission and per-rule feedback summaries, and `POST /v1/exports/training` for Parquet training extracts.
- Ships synthetic D1-style STIX/O5 fixtures and small Engine/XAI/Gateway client stubs for L1-style tests; no real sibling service is required.
- Imports historic mmt-operator v1.7.8 security-alert exports and campaign archive files into the existing alert table; the imported alerts are searchable through the same alert API.
- Does **not** implement auth or edge backends; those remain later scope. Versioned baseline lifecycle storage, retention lifecycle controls, Parquet training extracts, and a Helm chart with a QuestDB checkpoint backup/restore drill are included.

## Run it

Requirements: Docker with the Compose plugin, `uv`, and Python 3.11 or 3.12. Host ports are bound to localhost only.

```sh
uv sync --locked
make compose-up
curl http://127.0.0.1:19120/v1/health
```

Replay the synthetic fixtures twice; the second run must not add rows:

```sh
uv run secanod-event-store-replay fixtures/d1_alerts.json
uv run secanod-event-store-replay fixtures/d1_alerts.json
uv run secanod-event-store-replay fixtures/detections.json --topic secanod.int.detections
curl 'http://127.0.0.1:19120/v1/alerts?entity=192.0.2.20'
curl 'http://127.0.0.1:19120/v1/stats?bucket=hour&group=rule,priority'
```

Import historic mmt-security alerts. The importer accepts a report CSV, a JSON/JSONL export of the operator's numeric-keyed `security` documents, a directory containing those files, or a zip/tar campaign archive containing them. It converts report type `10` rows into the deterministic STIX alert shape used by the live ingest contract and writes them directly to QuestDB. Re-running it is idempotent. `--priority` selects the STIX priority assigned to imported rows because the v1.7.8 export has no priority column.

```sh
uv run secanod-event-store-import fixtures/archives/mmt-security.csv --priority high
curl 'http://127.0.0.1:19120/v1/alerts?entity=192.0.2.200'
```

Write and read a window as the Engine would:

```sh
curl -X PUT http://127.0.0.1:19120/v1/windows/192.0.2.20 \
  -H 'content-type: application/json' \
  -d '{"windows":[{"signal":"netflow","windowStart":"2027-01-10T10:00:00Z","windowEnd":"2027-01-10T10:05:00Z","features":{"events":3}}]}'
curl http://127.0.0.1:19120/v1/windows/192.0.2.20
```

Write and read a versioned baseline as the Engine would. `initialTrainingPeriodSeconds` is a synthetic example value, not a performance target:

```sh
curl -X PUT http://127.0.0.1:19120/v1/baselines/192.0.2.20/netflow \
  -H 'content-type: application/json' \
  -d '{"status":"training","versionTime":"2027-01-10T10:00:00Z","parameters":{"lifecycle":{"initialTrainingPeriodSeconds":300},"model":{"mean":3}},"rareEvents":[{"kind":"maintenance","label":"synthetic-maintenance-window"}]}'
curl http://127.0.0.1:19120/v1/baselines/192.0.2.20/netflow
```

Stop and remove the POC containers, network and local QuestDB volume:

```sh
make compose-down
```

Compose objects use the `secanod-event-store-` prefix. Ports: API `127.0.0.1:19120`, QuestDB HTTP/PostgreSQL-wire `19121/19122`, Kafka `19123`. The named volume `secanod-event-store-questdb-data` is local POC state and is deleted by `make compose-down` and by the end-to-end test. Built/pulled images documented here are `secanod-event-store-api:local`, `questdb/questdb:8.2.1` and `redpandadata/redpanda:v24.3.6`.

## Helm and backup/restore

`deploy/helm/secanod-event-store` installs QuestDB, Redpanda, the API and the ingest worker with ClusterIP-only Services. QuestDB exposes the HTTP, PostgreSQL-wire and ILP ports inside the cluster and stores its root on a PVC. The backup/restore procedure is documented in [docs/backup-restore.md](docs/backup-restore.md).

The local drill builds a throwaway kind cluster, installs the chart, replays synthetic fixtures, creates a checkpoint backup, restores it, and checks exact restored alert IDs plus a post-backup sentinel. It uses only `127.0.0.1:19120` on the host and skips when the port or required tools are unavailable:

```sh
make helm-e2e-test
```

Set `HELM_E2E_REQUIRED=1` to make missing prerequisites a failure. The drill deletes only the kind cluster, Docker network, namespace and temporary files it created.

## Test it

```sh
make test
```

This single command installs the project-local `.venv`, runs unit tests and runs the end-to-end POC path. The end-to-end test rebuilds the Compose stack, replays fixtures twice, checks windows and versioned baseline lifecycle reads/writes through an Engine stub, search/related/stats/feedback through XAI/Gateway stubs, ingest of detections, and a synthetic A4-shaped volume replay; it reports the measured ingest rate and removes its containers/network/volume. Run lint and the secret scan with:

```sh
make lint
uv run pre-commit run --all-files
```

CI is defined in `.github/workflows/ci.yml` and runs lint, the secret scan, unit tests, the Compose end-to-end test and the Helm backup/restore drill on GitHub-hosted runners. It needs no secrets and no live LLM.

## Configuration

All configuration is environment-based; defaults are safe local POC values and no secret is required.

| Variable | Default | Use |
|---|---|---|
| `QUESTDB_URL` | `http://127.0.0.1:19121` | QuestDB HTTP SQL endpoint |
| `KAFKA_BOOTSTRAP_SERVERS` | `127.0.0.1:19123` | Kafka bootstrap servers |
| `KAFKA_GROUP_ID` | `secanod-event-store-ingest` | ingest consumer group |
| `RULE_ALERTS_TOPIC` | `secanod.int.rule-alerts` | STIX rule-alert input |
| `DETECTIONS_TOPIC` | `secanod.int.detections` | O5/O6/O7 input |
| `INGEST_DETECTIONS` | `false` locally, `true` in Compose | enable detection ingest |
| `SECANOD_UC` | `UC1` | UC tag when messages do not carry one |
| `SECANOD_DATA_CLASS` | `internal` | data-class tag when messages do not carry one |
| `SECANOD_SCHEMA_FILE` | `schemas/tables.sql` | schema DDL file |
| `QUESTDB_TIMEOUT_SECONDS` | `10.0` | QuestDB HTTP timeout |
| `SECANOD_RETENTION_POLICY` | empty (retention disabled) | JSON retention rules; see below |
| `SECANOD_RETENTION_SWEEP_INTERVAL_SECONDS` | `3600.0` | interval between API retention sweeps |
| `API_HOST` / `API_PORT` | `127.0.0.1` / `19120` | direct local API bind; Compose sets container values |

### Query memory bounds

`/v1/related` keeps its documented 100-row default and maximum. Broad alert
and detection history reads keep the existing response envelopes but are
fetched from QuestDB in deterministic keyset pages of at most 100 rows and
serialized incrementally, so a large history response does not require one
result-sized allocation in the API process. `/v1/stats` computes its time
buckets, selected groups and counts in one aggregate QuestDB query, so a broad
stats scan does not materialize every candidate alert row in the API process.

### Ingest batching and backpressure

The Kafka ingest worker buffers alerts and writes them as InfluxDB Line
Protocol batches through QuestDB's HTTP `/write` endpoint — the ILP ingest
interface named in `architecture.md` — with one bounded POST per chunk of up
to 500 rows, flushed at least every 2 s (`BATCH_MAX_MESSAGES = 2000`,
`BATCH_MAX_AGE_SECONDS = 2.0` in `secanod_event_store/ingest.py` and
`ALERT_BATCH_SIZE = 500` in `secanod_event_store/storage.py`). The chunks of
one buffered batch are written by at most `ALERT_BATCH_WRITE_WORKERS = 4`
concurrent writer threads, then the worker waits for every chunk before
committing Kafka offsets, so write concurrency does not weaken the
offset-commit-after-write rule. The `alerts` table is a WAL table with
QuestDB-native `DEDUP UPSERT KEYS(ts, stix_id)`; the same keys are enabled
idempotently for existing deployments. Because the timestamp is part of that
database key, alerts carrying their alert time in immutable STIX bundle
content (`observed-data.first_observed`, `observed-data.created`, or
`x-attack-type.created`) use native deduplication with no read-before-write
existence query. The unchanged message schema also accepts alerts whose
timestamp can come only from the transport envelope. That metadata can change
when the same STIX id is republished, so only this narrow class uses bounded
batched STIX-id existence lookups (`SELECT DISTINCT ... IN`, never one query
per alert); every lookup for a synchronous input batch finishes before any of
its write chunks starts. The `BATCH_MAX_MESSAGES` input bound therefore also
bounds lookup-list memory. Alert dedup uses an in-memory recent-id cache
(bounded LRU, `SEEN_ALERT_IDS_LIMIT`) and whole-input-batch id checks as fast
paths. For deterministic alerts, database-native deduplication covers exact
redelivery, worker restarts, retries and redelivery outside the cache; for
envelope-timestamped alerts, the batched lookup is the STIX-id guard when
republication changes the derived timestamp. On transient
QuestDB errors (for example `max txn-inflight limit reached`) the worker
retries the whole pending batch with exponential backoff capped at 30 s per
attempt and only commits Kafka offsets after a successful write, so
backpressure slows ingestion instead of failing the API path or dropping
alerts. Documented limits an ingestion harness can measure: at most
`BATCH_MAX_MESSAGES` alerts are held in memory per worker, the write path
issues one ILP POST per chunk of at most 500 alerts, at most four chunk
writes per worker are in flight, and an alert whose single-row
representation exceeds the repository's existing
`ALERT_INSERT_MAX_QUERY_LENGTH` bound is rejected as invalid input rather
than retried forever. QuestDB does not report rows discarded by native
deduplication, so ingest duplicate counters count duplicates detected before
writing rather than database-deduplicated redeliveries. The single-alert
`insert_alert_if_absent` path (used by the historic archive import CLI) still
performs a database existence check and keeps the SQL `/exec` write path.

### Retention and data-class visibility

`dataClass` is restricted to the documented values `public`, `internal` and `sensitive` on alert, detection, feedback, window and baseline inputs; an invalid default `SECANOD_DATA_CLASS` fails startup. Outward query/API responses are export-safe: rows whose `data_class` is `sensitive` or an unrecognized legacy value are never returned. Sensitive rows may still be stored and joined internally (for example false-positive feedback can reference a sensitive alert) until their retention expires.

Retention is disabled until the operator supplies `SECANOD_RETENTION_POLICY`; the project does not choose UC retention durations. The value is a JSON list of rules:

```json
[
  {"table": "alerts", "uc": "UC1", "dataClass": "sensitive", "ttlSeconds": 86400},
  {"table": "alerts", "uc": "*", "dataClass": "internal", "ttlSeconds": 2592000}
]
```

This is a shape example only, not a UC-agreed retention matrix. `table` may be one of the event-store tables or `*`; `uc` and `dataClass` may be exact values or `*`; `ttlSeconds` must be a positive integer. Exact fields take precedence over wildcards, and a later rule wins a same-specificity tie. Rows without a matching rule are retained.

Expired rows are excluded exactly at read time. The API also sweeps retention periodically: because QuestDB 8.2.1 cannot delete individual rows and the pinned tables are partitioned by day, a sweep physically drops only inactive partitions that cannot contain an unexpired row. The physical cutoff is a closed horizon derived only from the policy and the clock — the longest applicable TTL floored to a UTC day — never from the currently stored rows, so a delayed or out-of-order write can never land an unexpired row in a dropped partition. A table is physically swept only when its rules include a catch-all `uc=*` / `dataClass=*` rule; without one, rows outside the policy never expire and no finite safe horizon exists, so only read-time expiry applies there. The newest populated partition is always kept; rows expired inside a retained partition remain logically invisible until their whole partition can be dropped. Set the two retention environment variables on the API process (or an equivalent Compose override/deployment environment) to enable the sweep.

## Contracts

- Message JSON Schemas: `schemas/*.schema.json`
- Database DDL v1: `schemas/tables.sql`
- REST contract v1: `openapi.yaml` (FastAPI also serves `/openapi.json`)
- Fixtures: `fixtures/`; sibling clients used in tests are explicitly named stubs in `tests/stubs/`

## Repository rules

Do not commit use-case data or credentials. Fixtures are synthetic; sensitive use-case data is processed on-premises only.

## License

Apache-2.0, see [LICENSE](LICENSE).

## Acknowledgment

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/eu-funded-neg.png">
  <img src="docs/images/eu-funded-pos.png" alt="Funded by the European Union" width="320">
</picture>

secAnoD is developed by Montimage within the SECASSURED project.

Funded by the European Union. Views and opinions expressed are however those of the author(s) only and do not necessarily reflect those of the European Union or the European Cybersecurity Industrial, Technology and Research Competence Centre. Neither the European Union nor the granting authority can be held responsible for them.
