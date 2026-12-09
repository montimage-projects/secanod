# MMT report inventory (P0/P1)

Observed with `ghcr.io/montimage-projects/mmt-image:latest`, mmt-operator
v1.7.8/mmt-probe v1.6.5 sample output, and the prefixed plugin-enabled POC
builder image. Fixtures are generated from tiny synthetic or public PCAPs; no
production data is included.

| Report id | Name used here | Shape in JSON mode | POC use | Fixture |
|---:|---|---|---|---|
| 1 | probe/DPI/security version | JSON array or CSV row | ignored by normaliser | both JSON fixtures |
| 10 | mmt-security alert | JSON array or CSV row; detail object is element/field 9 | `rule_alert` input, including `rule_id`, verdict, description and extracted attributes; offline/backwards-compatible input, not the integration STIX alert feed | `tests/fixtures/mmt/mmt-security-synscan-sample.jsonl`, `tests/fixtures/mmt/mmt-ocpp-heartbeat-alert-sample.jsonl`, `tests/fixtures/mmt/mmt-native-probe-sample.csv` |
| 100 | session report | JSON array or CSV row | `network_flow` input with endpoints, `byte_count`/`packet_count`, timestamps and protocol hierarchy; valid streaming evidence on `secanod.int.events` | all fixtures |
| 1000 | configured event report | JSON array or CSV row | accepted generic `network_flow` input when configured, e.g. `ip-event`; valid streaming evidence on `secanod.int.events` | `tests/fixtures/mmt/mmt-event-session-sample.jsonl` |

The native rows/arrays share one positional layout. Relevant zero-based
positions are:

- common prefix: index 0 report id, index 1 probe id, index 2 input source,
  index 3 report timestamp;
- report id 10: index 4 rule/property id, indexes 5–7 verdict/type/description,
  index 8 alert details object (in CSV mode the object is one JSON-encoded
  final field, so its commas are not CSV separators);
- report id 100: indexes 6/7 protocol hierarchy, index 8 active-flow count,
  index 9 data volume/byte volume, index 10 payload volume, index 11 packet
  count, index 18 flow-start timestamp, indexes 19/20 source/destination IP,
  indexes 24/25 server/client port. The normaliser currently consumes index 9
  as `byte_count` and index 11 as `packet_count`; indexes 8 and 10 are not
  currently consumed. Streaming normalization uses index 3 as the evidence
  timestamp and index 18 as the start of the cumulative report coverage
  interval `[flow start, report timestamp]`;
- report id 1000 (`ip-event`): index 4 event name, index 5 trigger IP, index 6
  `arp.ar_hln`, index 7 `ip.src`, index 8 `meta.proto_hierarchy`.

Notes:

- File names are `<epoch>_0_data.csv` even in JSON mode; in JSON mode content
  is JSON lines, while the default CSV mode writes comma-separated rows.
- `.sem` files were empty in the sampled offline runs.
- The stock public image cannot compile OCPP rules; `docker/mmt-ocpp/Dockerfile`
  builds the pinned plugin-aware image used only by this repository.
- Security analysis must be enabled with `-X security.enable=true` when using
  the default probe configuration.
