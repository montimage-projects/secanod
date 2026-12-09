# secanod-api-gateway

**API Gateway** — a subcomponent of **secAnoD** (AI-based Attack (Anomaly) Detection, SECASSURED task T4.3, Montimage).

> Status: proof-of-concept implementation. Fixtures are synthetic or derived from public data.

## What it is

The front door of secAnoD. In the architecture it is a FastAPI service that exposes REST APIs for alerts, statistics and configuration, shows alerts and XAI reports to the Security Operator, holds the allowlist configuration, and is the egress point for STIX alerts with priority (Critical / High / Medium / Low) to secAISOAR [FACT: Arch § 5.8].

**How we build it [PROPOSAL]: configurable, and simple first.**

| Stage | What passes / what is exposed |
|---|---|
| POC | **security alerts only** (mmt-security rule alerts, STIX) pass through to `<UC>.SECANOD.alerts`; REST API is **read-only** (alerts, stats, health); configuration from a file at start-up |
| MVP | more alert sources enabled **by configuration** (LLM Engine detections, XAI report links); **feedback API**: an operator marks an alert as a **false positive** or reports a **false negative** (missed attack) per rule |
| Later | allowlist (secAnoD-05) built on the feedback (a confirmed false positive can become an allowlist entry with an expiry); configuration write API |


## POC implementation (P0/P1)

The POC is a stateless FastAPI relay and read-only API:

- consumes mmt-security STIX 2.1 bundles from `secanod.int.rule-alerts`;
- applies configured rule/priority filters and optional per-rule priority overrides;
- forwards alerts unchanged otherwise (byte-for-byte in the default pass-through path) to `<UC>.SECANOD.alerts`;
- publishes health envelopes on `<UC>.SECANOD.health`;
- serves `GET /v1/alerts`, `/v1/alerts/{id}`, `/v1/stats`, `/v1/health` and `/v1/config` by reading the Event Store API; apart from the feature-enabled feedback endpoints, write methods are rejected: anonymous writes return 401, an authenticated caller without the required role gets 403, and an authorized write gets 405;
- consumes XAI report envelopes from `secanod.int.xai` into a bounded, rebuildable in-memory index, adds `xai_report_ref` and `xai_report_url` to alert reads when a report already exists, and serves the report envelope at `GET /v1/xai/{reportId}` without delaying alert relaying;
- when `api.feedback: true`, accepts authenticated `POST /v1/feedback` false-positive and false-negative reports from callers with feedback permission, stores them through the Event Store API, publishes the same `AlertFeedbackSubmitted` envelope on `secanod.int.feedback`, and serves stored per-rule summaries at `GET /v1/rules/{ruleId}/feedback`.

The optional GW-2.1 detection path is disabled by default. With `sources.detections.enabled=true`, the gateway also consumes O5/O6/O7 detection envelopes from `secanod.int.detections`, validates them, and keeps a small bounded per-UC correlation cache. A rule alert merges with cached detections that share an observed entity IP and overlap its time window; when a detection lists `relatedRuleAlerts`, the alert's original bundle id or mmt-security rule id must be listed too. A merged output keeps the original STIX objects and the source bundle id, and carries the detection id, event id/type, label, confidence and optional priority in `x-attack-type-ext.detections`. Detection priority is evidence metadata, not a replacement for the rule-alert priority. The relay never delays a rule alert to wait for a detection, so correlation is opportunistic: a detection that arrives after the alert does not rewrite an already forwarded bundle. With the flag off — or with no matching detection — the existing pass-through behaviour is unchanged.

The Compose end-to-end path uses an event-store contract stub and a secAISOAR `MMTProbeAdapter` contract stub because those peer services are not part of this repository. Both stubs are explicitly named as stubs and follow the documented contracts.

### Run locally

```bash
uv sync --frozen
uv run python -m secanod_api_gateway --config config/poc.yaml --check-config
uv run python -m secanod_api_gateway --config config/poc.yaml --host 127.0.0.1 --port 19130
```

Without a reachable Kafka/Event Store the API starts in degraded health; configure real endpoints before relying on it.

### Test

```bash
make lint   # ruff
make test   # unit/STIX contract tests + Compose end-to-end test
```

`make test` builds `secanod-api-gateway:local`, starts Redpanda (`redpandadata/redpanda:v24.3.6`, retained as a local Docker image), the gateway and the two contract stubs, publishes the committed D1 contract fixtures and matching synthetic XAI reports, and verifies relayed ids/priorities/raw JSON, anonymous-write rejection, otherwise read-only writes, opening each linked XAI report, Event Store feedback storage, per-rule visibility through the Gateway, and receipt of feedback by an Engine-compatible Kafka consumer. It then removes all containers, the network and the broker volume. While running, only the gateway is exposed on `127.0.0.1:19130`.



### A4 replay measurement

```bash
./scripts/measure-a4-replay.sh 300
```

The measurement runner starts a fresh Compose deployment, replays deterministic per-copy variants of the committed A4 fixture (unique bundle/session ids and shifted timestamps, same byte size) through `secanod.int.rule-alerts` and the relay output topic, pairs outputs to inputs by exact payload content, reports latency, message/byte volume, loss, duplicate and unexpected outputs as JSON, samples the Gateway process RSS during the replay, and removes the Docker objects it started. The measurement is reproducible with `scripts/measure-a4-replay.sh`.

### Operator feedback

`POST /v1/feedback` is disabled by default. Enable it explicitly with `api.feedback: true`; `api.read_only: true` still keeps the other write methods closed. Callers authenticate with `X-API-Key` and need the `feedback` permission (both the `operator` and `admin` roles have it). A false-positive report names the alert and reason:

```json
{
  "feedbackId": "fb-api-fp",
  "type": "false_positive",
  "alertId": "bundle--11111111-1111-4111-8111-111111111111",
  "reason": "benign scanner",
  "operator": "analyst-1"
}
```

A false-negative report names the observation window, entity, expected rule or MITRE technique, and evidence reference:

```json
{
  "feedbackId": "fb-api-fn",
  "type": "false_negative",
  "window": {"start": "2023-05-09T00:00:00Z", "end": "2023-05-09T00:05:00Z"},
  "entity": {"ip": "192.0.2.20"},
  "expected": {"ruleId": "20"},
  "evidenceRef": "evidence://synthetic/fn",
  "operator": "analyst-1"
}
```

The Gateway fills in the use case and any omitted `feedbackId`, wraps the report in the documented `AlertFeedbackSubmitted` envelope with `eventSource: secanod.gateway`, stores it with `POST {event_store}/v1/feedback`, then publishes the same envelope on `secanod.int.feedback`. Supplying a stable caller-generated `feedbackId` lets a retry use the Event Store's idempotency; duplicates are still published so a retry can recover from a publication failure. The Gateway exposes the stored items by rule at `GET /v1/rules/{ruleId}/feedback`, validating and proxying the Event Store summary contract. Optional `uc` and `limit` query parameters select the use case and number of latest items (1–100, default 5).

Feedback text fields have bounded input-validation limits: `feedbackId`, `uc`, `operator`, `expected.ruleId` and `expected.mitre` at most 128 characters; `alertId`, `entity.ip` and `entity.assetId` at most 256 characters; `evidenceRef` at most 1024 characters; and `reason` at most 4000 characters. Oversized values are rejected with HTTP 422 before storage or publication. The complete `POST /v1/feedback` body is capped at 64 KiB; larger requests are rejected with HTTP 413 before JSON parsing. These are input-validation limits, not performance targets.

### Configuration

Configuration is YAML plus environment overrides. Start from `config/poc.yaml`; the Compose example is `config/compose.yaml`; the JSON schema is `docs/config-schema.json`; the OpenAPI draft is `docs/openapi-v1.yaml`.

Environment variables use the `SECANOD_GW_` prefix and `__` as the nesting separator, with YAML scalar parsing. Examples:

```bash
export SECANOD_GW_CONFIG=config/poc.yaml
export SECANOD_GW_UC=UC5
export SECANOD_GW_KAFKA__BOOTSTRAP=broker:9092
export SECANOD_GW_EVENT_STORE__URL=http://event-store:8000
export SECANOD_GW_FILTERS__MIN_PRIORITY=medium
export SECANOD_GW_PRIORITY_OVERRIDES='{"20":"critical"}'
export SECANOD_GW_SOURCES__DETECTIONS__ENABLED=true
```

Kafka relay flow control is configurable. The defaults are resource-bounding input-validation limits, not performance targets:

| Key | Default | Bound |
|---|---:|---|
| `kafka.consumer_fetch_max_bytes` | 1048576 | Maximum bytes requested in one consumer fetch |
| `kafka.consumer_max_partition_fetch_bytes` | 262144 | Maximum bytes requested per partition in a fetch |
| `kafka.consumer_max_poll_records` | 100 | Maximum records the relay processes from one poll |
| `kafka.producer_max_batch_size` | 16384 | Maximum producer batch bytes per partition |
| `kafka.producer_max_request_size` | 1048576 | Maximum producer request bytes |
| `kafka.producer_linger_ms` | 0 | Producer batching delay in milliseconds |
| `kafka.producer_max_inflight_messages` | 1 | Maximum relay produce completions awaiting acknowledgement |
| `kafka.producer_max_inflight_bytes` | 1048576 | Maximum payload bytes in those awaiting completions |

The consumer and producer client values are passed to aiokafka. The two in-flight values are enforced by the Gateway relay because aiokafka exposes per-partition batch backpressure but no total producer memory or in-flight-request limit. The relay issues sends in input order, waits for the oldest completion before exceeding either in-flight bound, and commits a consumed batch only after that batch's sends complete; an interrupted batch is consumed again instead of being committed as relayed. The configuration rejects inconsistent limits, such as a per-partition fetch larger than the total fetch, a batch larger than the producer request, or an in-flight byte bound smaller than the producer request bound.

### Authentication and roles

Requests can authenticate with the `X-API-Key` header. Deployment configuration stores only lowercase SHA-256 hex digests of high-entropy keys in `api.auth.keys`; never commit raw keys or key hashes for real credentials. Roles are `operator` (read and feedback permissions) and `admin` (read, feedback and admin permissions).

Write methods are authorized before the read-only POC rejection: an anonymous write returns 401 and an authenticated caller without the required role returns 403. `POST /v1/feedback` is available to a caller with feedback permission when `api.feedback` is enabled; other authorized writes return 405 until their endpoints are implemented. Reads stay open by default. Set `api.auth.read_requires_auth: true` to require a key with read permission on `/v1/alerts`, `/v1/stats`, `/v1/config`, `/v1/xai/{reportId}` and `/v1/rules/{ruleId}/feedback`; `/v1/health` stays open, while Kubernetes startup, readiness and liveness probes use the dependency-free `/livez` operational endpoint.

```yaml
api:
  auth:
    read_requires_auth: false
    keys:
      - name: operator
        role: operator
        api_key_hash: "0000000000000000000000000000000000000000000000000000000000000000"
```

TLS Kafka connections can use `kafka.security: tls` and optional CA/client certificate file paths. Do not put secrets in the repository or in committed config files.

### Helm chart

The Helm chart is `deploy/helm/secanod-api-gateway`. It deploys the gateway as a ClusterIP service on port 8000 and renders the application configuration into a ConfigMap. The default image is the local reference `secanod-api-gateway:local`; the default Kafka and Event Store endpoints are `broker:9092` and `http://event-store:8000`. Real deployments must override the image and endpoints for their environment.

Linting and rendering require Helm:

```bash
helm lint deploy/helm/secanod-api-gateway
helm template secanod-api-gateway deploy/helm/secanod-api-gateway
```

Override the image and endpoints through values, for example:

```bash
helm template secanod-api-gateway deploy/helm/secanod-api-gateway \
  --set image.repository=registry.example.com/secanod-api-gateway \
  --set image.tag=0.1.0 \
  --set config.kafka.bootstrap=broker:9092 \
  --set config.event_store.url=http://event-store:8000
```

The throwaway-cluster end-to-end check requires Docker, Helm, kubectl, kind and python3:

```bash
bash scripts/e2e-helm.sh
HELM_E2E_REQUIRED=1 bash scripts/e2e-helm.sh
```

The script builds `secanod-api-gateway:local`, creates the isolated Docker network and kind cluster both named `secanod-api-gateway-helm-e2e`, exposes the temporary API server on `127.0.0.1:19130`, installs release `secanod-api-gateway-e2e` in namespace `secanod-api-gateway-e2e`, verifies `/v1/config` inside the gateway pod, and deletes the release, namespace, cluster, network and temporary kubeconfig. It never uses the ambient kubectl context. If those objects already exist it refuses to use them. In the default mode the check prints `SKIP` and exits zero when a prerequisite is missing, Docker is unavailable or the loopback port is occupied; `HELM_E2E_REQUIRED=1` makes those conditions fail.

## License

Apache-2.0, see [LICENSE](LICENSE).

## Acknowledgment

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/eu-funded-neg.png">
  <img src="docs/images/eu-funded-pos.png" alt="Funded by the European Union" width="320">
</picture>

secAnoD is developed by Montimage within the SECASSURED project.

Funded by the European Union. Views and opinions expressed are however those of the author(s) only and do not necessarily reflect those of the European Union or the European Cybersecurity Industrial, Technology and Research Competence Centre. Neither the European Union nor the granting authority can be held responsible for them.
