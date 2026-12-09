# secanod-llm-engine

**LLM Detection Engine** — a subcomponent of **secAnoD** (AI-based Attack (Anomaly) Detection, SECASSURED task T4.3, Montimage).

> Status: proof-of-concept implementation with contracts, fixtures, golden dataset v0, rule-generation harness, tests and benchmark report. Fixtures are synthetic or derived from public data.


## POC quick start (P0/P1)

The implemented POC path is UC5/OCPP only: normalise OCPP flow rows and MMT
JSON reports, build reproducible 10-second windows, score two independent
signal types (`network_flow` and `application_behavior`) with IsolationForest,
require agreement of at least two independent indicators, reason over surviving
candidates through an OpenAI-compatible endpoint, and publish schema-valid O5
envelopes. In addition to the offline file flow, `consume` runs the documented
Kafka input/output path: envelope-form MMT reports from `secanod.int.events`
are windowed per entity and O5 detections are published to
`secanod.int.detections`. The OCPP A3 Heartbeat-flood rule path validates target context plus
the plugin attribute catalogue, compiles the generated rule in a plugin-aware
MMT image, and verifies that it fires on a synthetic Heartbeat-flood PCAP.

### Setup and test

```sh
uv sync --python 3.11 --extra dev
make test
make lint
```

`make test` runs unit tests, the golden-set end-to-end benchmark test with a
mock LLM, and the MMT rule compile/fire integration tests when the local
`secanod-llm-engine-mmt-ocpp:poc` image exists. The optional live endpoint test
is not part of the default suite:

```sh
make test-live
```

### Run the benchmark

```sh
uv run secanod-llm-engine benchmark \
  --train-csv data/golden/v0/ocpp16-app-layer-combined-train.csv.gz \
  --test-csv data/golden/v0/ocpp16-app-layer-combined-test.csv.gz \
  --output-dir reports/poc-benchmark
```

The benchmark writes `benchmark.json` and `benchmark.md` under a stable run id.
The committed run is in `reports/poc-benchmark/run-503393f3b7865391/`.

### Train and detect

```sh
uv run secanod-llm-engine train \
  --train-csv data/golden/v0/ocpp16-app-layer-combined-train.csv.gz \
  --model-out models/t1.joblib
uv run secanod-llm-engine detect \
  --input-csv data/golden/v0/ocpp16-app-layer-combined-test.csv.gz \
  --model models/t1.joblib --output-dir outputs/poc
```

Offline `detect` publication uses the explicit local stub: append-only files
such as `outputs/poc/secanod.int.detections.jsonl`, following the integration-plan
envelope and topic contract. Add `--live-llm` to use the configured real
endpoint; without it a deterministic mock is used.

`detect` reads the input CSV in row-bounded chunks (`--chunk-size`, default
10000 rows) and evaluates windows as event time advances instead of waiting
for all input or windows to finish. Replay uses a bounded event-time lateness
horizon: rows reordered within that horizon produce the same windows as the
batch pipeline, while later rows cannot reopen a window already emitted. That
bounded-lateness contract is what keeps memory independent of input size;
exact replay of arbitrarily late rows and streaming partial output cannot both
be guaranteed without retaining the whole input. In-memory evidence is limited
to the current chunk plus events that can still belong to an open or
late-tolerant window. Each schema-valid detection is appended immediately
after its window is evaluated, so an interrupted run leaves the detections
already written as valid JSONL. The output envelope and JSONL format are
unchanged.

### Consume and publish through Kafka

```sh
uv run --extra kafka secanod-llm-engine consume \
  --bootstrap-servers broker:9092 \
  --input-topic secanod.int.events \
  --feedback-topic secanod.int.feedback \
  --output-topic secanod.int.detections
```

The streaming command consumes the documented envelope form with the raw MMT
report in `payload.report`.

#### `secanod.int.events` producer contract

Every message on `secanod.int.events` is one schema-valid SecOpsTwin envelope
(`schemas/envelope.schema.json`) with `specVersion: "1.0"`, `eventType:
"MmtReport"`, a stable unique `eventId`, the probe identity in `eventSource`,
and the report timestamp as an RFC 3339 UTC `timestamp`. `payload.report`
carries exactly one native mmt-probe report — never a batch — in either form
the probe can write:

- JSON output mode: the complete report array, for example
  `[100,3,"probe",1700000000.5,...]`; or
- CSV output mode: one complete CSV report line encoded as a JSON string.

The engine's streaming evidence contract uses report id 100 (session reports)
and report id 1000 (configured event reports). A session report's relevant
fields, using zero-based indexes, are the common prefix `[100, probe_id,
source, report_timestamp]`, protocol hierarchy at indexes 6/7, the native
counters at indexes 8–11 (index 8 active-flow count, index 9 data volume/byte
volume, index 10 payload volume, index 11 packet count), flow start at index
18, source/destination IP at indexes 19/20, and server/client ports at indexes
24/25. The normaliser currently consumes index 9 as `byte_count` and index 11
as `packet_count`; indexes 8 and 10 are not currently consumed. For streaming
correlation the session report timestamp is its report-generation time (index
3), while index 18 is retained internally as the start of the interval the
cumulative report covers. Because the native report has no per-window counter
breakdown, the engine treats it as network-flow evidence covering `[flow start,
report timestamp]`; it corroborates already-created same-entity windows that
intersect that interval, but the coverage interval never creates additional
windows or a detection by itself. A zero flow start therefore degrades to point
evidence at report time. This keeps long-lived sessions correlated with
packet-time ip-events inside the configured bounded retention horizon without
changing the output schema, deterministic ordering, or replay idempotency. An
`ip-event` report is `[1000, probe_id, source,
report_timestamp, "ip-event", trigger_ip, arp.ar_hln, ip.src,
meta.proto_hierarchy]`. The normaliser also accepts native mmt-security report
id 10 (`[10, probe_id, source, report_timestamp, rule_id, verdict, type,
description, details_object]`) for offline regression inputs and backwards
compatibility, but integration security alerts are the STIX feed on
`secanod.int.rule-alerts`; native id-10 CSV/JSON lines are not a replacement
for that feed.

mmt-probe's own Kafka output publishes native report lines, not this envelope.
The integration repository therefore still needs a thin MMT events producer
(adaptor). Its contract is deliberately small: read complete probe report
lines or output messages; drop empty lines and id-1 startup/version reports;
forward each id-100/id-1000 report unchanged in `payload.report` (JSON array
for JSON mode, original CSV line as a string for CSV mode); create a unique
`eventId` that is stable when the same report is redelivered; set the envelope
timestamp from report field index 3; and publish the resulting envelope to
`secanod.int.events`. No additional Kafka topic is part of this contract.

It deduplicates replayed input envelopes by
`eventId` within the bounded in-memory retention horizon, groups reports into
the configured UTC/step-aligned windows, and publishes only schema-valid
`AnomalyClassified` envelopes. Configured MMT event reports are treated as
network-event indicators; matching session reports are corroborating
network-flow evidence, so session telemetry alone does not raise a detection.
The streaming path does not train or update IsolationForest models online.
When `event_store.url` or `SECANOD_EVENT_STORE_URL` is configured, it also runs
an Event Store-backed statistical baseline detector. That detector writes
append-only baseline versions through the Event Store `GET/PUT
/v1/baselines/{entity}/{signal}` API, trains for
`baseline.initial_training_period_seconds` (14 days by default), then keeps
learning only non-anomalous normal traffic. Ground-truth events labelled
`rare_legitimate` in training or benchmark input are retained as exact numeric
feature fingerprints in the baseline's `rareEvents` set; exact later repeats are
suppressed rather than re-alerted. Restarting the engine reloads the newest
stored baseline for each entity and signal. Because the current Event Store
baseline reads are export-visible reads, this opt-in path accepts only `public`
or `internal` dataset classifications. Delivery is at-least-once:
evidence-bearing input offsets are committed only after their containing
windows leave the retention horizon, so a restart can redeliver input and
republish output. Deterministic detection ids make those output replays
idempotent for consumers.

The same consumer subscribes to the operator-feedback topic defined in the
integration plan, `secanod.int.feedback` by default. The topic is configurable
with `--feedback-topic` or `SECANOD_FEEDBACK_TOPIC`. Feedback uses the shared
envelope (`eventId`, `eventType`, `eventSource`, `timestamp`, `specVersion`,
`payload`) as published by secanod-api-gateway: `eventType` is
`AlertFeedbackSubmitted`, `eventSource` is `secanod.gateway`, `specVersion` is
`1.0`, and the payload carries `feedbackId`, `uc` and `type`. A false positive
also carries `alertId` and `reason`; a false negative carries `window`,
`entity`, `expected` (`ruleId` or `mitre`) and `evidenceRef`. For example:

```json
{
  "eventId": "22222222-2222-4222-8222-222222222222",
  "eventType": "AlertFeedbackSubmitted",
  "eventSource": "secanod.gateway",
  "timestamp": "2026-12-06T01:30:00.000Z",
  "specVersion": "1.0",
  "payload": {
    "feedbackId": "fb-test-fp",
    "uc": "UC5",
    "type": "false_positive",
    "alertId": "bundle--11111111-1111-4111-8111-111111111111",
    "reason": "benign scanner"
  }
}
```

Each accepted item is counted and emitted as one structured JSON log record
with its identifiers and the current received/malformed/duplicate counters;
free-text `reason` and operator identity are not logged. The consume command
configures root logging at INFO on stderr (leaving any preconfigured handlers
untouched) so these records are effectively emitted. Replayed envelopes are
idempotent by `eventId` behind a feedback-time watermark separate from the
input dedupe state, so operator feedback never prunes MMT input evidence.
Malformed feedback is counted, warning-logged and dropped without crashing or
joining the detection windows. Feedback is only observed in this step; it is
not used for retraining.

### Offline fine-tuning and model registry

The offline lifecycle uses a local checkout of the private
`montimage-projects/llm-finetune` repository. Its ML dependencies are not
installed by this project; create that environment separately and pass its
Python with `--llmtune-python` or `SECANOD_LLMTUNE_PYTHON`. Only synthetic or
public JSONL data may be used. GGUF conversion uses llama.cpp: clone it locally
and set `LLAMA_CPP_CONVERT` to its `convert_hf_to_gguf.py` script before
running the trainer.

The training environment must satisfy two upstream requirements, both verified
on Linux/aarch64 with an NVIDIA GPU: `unsloth` must be importable — without it
the upstream trainer silently falls back to a mock `gpt2` model instead of the
configured base model — and `transformers` must stay below 5.x because the
upstream trainer passes `report_to=None`, which transformers 5.x rejects. The
reference run used torch 2.14.1, transformers 4.57.6, trl 0.29.1, peft 0.22.0
and unsloth 2026.12.3.

```sh
uv run secanod-llm-engine finetune-prepare \
  --train-jsonl data/finetuning/synthetic-window-train.jsonl \
  --output-dir outputs/finetune \
  --llmtune-root /path/to/llm-finetune

uv run secanod-llm-engine finetune-run \
  --config outputs/finetune/llmtune-config.yaml \
  --output-dir outputs/finetune \
  --llmtune-root /path/to/llm-finetune \
  --llmtune-python /path/to/llm-finetune-env/bin/python
```

`finetune-prepare` validates the prompt/response JSONL and writes
`llmtune-config.yaml` plus a provenance manifest. `finetune-run` invokes
`python -m llmtune train --yes --export-gguf-only` without a shell, writes
`llmtune.log`, and prints the discovered `merged_models` and `gguf_exports`
artifact directories as JSON.

Register the export directory reported by `finetune-run` in a local
object-store registry. Model weights stay outside git; the registry copies
them into the registry directory and writes an immutable `model-card.json`
with artifact and training-data digests.

```sh
uv run secanod-llm-engine registry-register \
  --registry-dir outputs/model-registry \
  --name secanod-window-classifier \
  --artifact outputs/finetune/ollama_exports/<run>_gguf \
  --base-model unsloth/gemma-3-270m-it \
  --training-data data/finetuning/synthetic-window-train.jsonl \
  --training-config outputs/finetune/llmtune-config.yaml \
  --inference-model secanod-window-classifier

uv run secanod-llm-engine registry-list --registry-dir outputs/model-registry
```

`--export-gguf-only` deliberately stops before Ollama model creation because
the upstream email-phishing Modelfile is use-case specific. Create a small
Gemma-compatible Modelfile for the registered `model.gguf`, run
`ollama create secanod-window-classifier -f <modelfile>`, and then benchmark
the registered model through the local inference endpoint (the default is
`http://127.0.0.1:11434`). Remote endpoints are rejected.

```sh
uv run secanod-llm-engine benchmark-model \
  --registry-dir outputs/model-registry \
  --name secanod-window-classifier --version v1 \
  --test-jsonl data/finetuning/synthetic-window-test.jsonl \
  --output-dir reports/model-benchmarks
```

A reference run of this lifecycle on the committed synthetic fixtures is
evidenced in git: `reports/model-registry/` holds a copy of the registered
`model-card.json` (the GGUF weights it references by sha256 stay in the
gitignored live registry) and `reports/model-benchmarks/` holds the benchmark
report for the registered model; see `docs/poc-report.md` for details.

### Rule generation

```sh
docker build -t secanod-llm-engine-mmt-ocpp:poc -f docker/mmt-ocpp/Dockerfile .
uv run secanod-llm-engine generate-rule --compile --output-dir outputs/rules
```

The custom image is a test/build tool, not a replacement for the shared MMT
stack. It is prefixed `secanod-llm-engine-` and uses no host ports or network.

### Configuration

Defaults are safe and local. Environment variables override `profiles/UC5.yaml`.
The profile also selects the signal types each detector trains on and the
per-use-case scope enforced before windowing and after classification:

```yaml
signals:
  network_flow:
    detector: isolation_forest
  application_behavior:
    detector: isolation_forest
  rule_alert:
    detector: rule_alert
scope:
  protocols: [OCPP_EXAMPLE]
  threat_classes: [dos_flooding_heartbeat]
```

With the `scope` above, the UC5 pipeline excludes events outside the configured
protocol scope and suppresses classifications outside the configured threat
classes. Changing either list in YAML changes that boundary without a
code change.

Set `llm.on_prem_allowlist` in the profile, or the comma-separated
`LLM_ON_PREM_ALLOWLIST` environment variable, to operator-approved on-premises
exact hostnames or CIDR ranges such as `100.64.0.0/10`. The default is empty:
only loopback and RFC1918-style private endpoints remain local without it, and
truly external endpoints still require the `ALLOW_EXTERNAL_LLM` public-data
opt-in.

| Variable | Default | Meaning |
|---|---|---|
| `PROFILE` | `central` | only `central` is implemented in P1 |
| `SECANOD_INSTANCE` | `poc` | instance suffix in `eventSource` |
| `SECANOD_DATASET_CLASSIFICATION` | `public` | data classification used for endpoint safety |
| `SECANOD_WINDOW_SECONDS` / `SECANOD_WINDOW_STEP_SECONDS` | `10` / `10` | window length/step |
| `SECANOD_MIN_INDEPENDENT_INDICATORS` | `2` | correlation-gate minimum; lower values are rejected |
| `SECANOD_EVENT_STORE_URL` | unset | opt-in Event Store base URL for adaptive baselines |
| `SECANOD_EVENT_STORE_TIMEOUT_SECONDS` | `10` | Event Store baseline API timeout |
| `SECANOD_BASELINE_TRAINING_PERIOD_SECONDS` | `1209600` | initial baseline training period; the default is 14 days |
| `LLM_BASE_URL` | `http://127.0.0.1:8801/v1` | OpenAI-compatible endpoint |
| `LLM_MODEL` | `montimage-dgx-spark` | endpoint model name |
| `LLM_TIMEOUT_SECONDS` | `30` | live endpoint timeout |
| `LLM_ON_PREM_ALLOWLIST` | empty | comma-separated exact hostnames or CIDR ranges treated as on-premises endpoints |
| `SECANOD_LLMTUNE_PYTHON` | `python3` | Python containing the llm-finetune training dependencies |
| `SECANOD_KAFKA_BOOTSTRAP_SERVERS` | `broker:9092` | bootstrap servers for `consume` |
| `SECANOD_EVENTS_TOPIC` | `secanod.int.events` | envelope-form MMT input topic |
| `SECANOD_FEEDBACK_TOPIC` | `secanod.int.feedback` | operator FP/FN feedback input topic |
| `SECANOD_DETECTIONS_TOPIC` | `secanod.int.detections` | O5 output topic |
| `SECANOD_GROUP_ID` | `secanod-llm-engine` | streaming consumer group |
| `ALLOW_EXTERNAL_LLM` | `false` | external endpoints are still refused unless the dataset classification is `public` |

No secrets are required or supported in committed configuration.

### Container image

```sh
make image
docker run --rm --network none secanod-llm-engine:poc --help
```

The runtime image contains the engine CLI and the optional Kafka client; its
default command is `consume`. Pass another CLI command (for example `--help` or
`benchmark`) to use the offline flows. The large input CSVs are not baked into
it; mount data and output directories when running a benchmark in a container.

## What it is

The AI part of secAnoD. It receives the events MMT extracts from network traffic (plus logs and flows from the use cases), classifies anomalies, detects multi-stage (APT) attacks, predicts likely next incidents, and drafts new LTL detection rules that are fed back into mmt-security. It also owns the offline ML lifecycle: model catalog, golden dataset, benchmarks, fine-tuning (LoRA/QLoRA/PEFT) and a versioned Model Registry [FACT: Arch § 5.6].

This is where the Grant Agreement's T4.3 promise lives: *"integrating MTI's monitoring framework (MMT) with LLM-based agents to analyse complex data streams from networks"* and *"explore and compare lightweight and resource-intensive LLM-based agents to identify optimal trade-offs between resource efficiency, detection accuracy, and security impact"* [FACT: GA § T4.3].

## License

Apache-2.0, see [LICENSE](LICENSE).

## Acknowledgment

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/eu-funded-neg.png">
  <img src="docs/images/eu-funded-pos.png" alt="Funded by the European Union" width="320">
</picture>

secAnoD is developed by Montimage within the SECASSURED project.

Funded by the European Union. Views and opinions expressed are however those of the author(s) only and do not necessarily reflect those of the European Union or the European Cybersecurity Industrial, Technology and Research Competence Centre. Neither the European Union nor the granting authority can be held responsible for them.
