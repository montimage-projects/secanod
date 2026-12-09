# Service-time benchmark

`scripts/benchmark_service_time.py` is the regression harness for template-mode
per-alert service time. It generates a deterministic burst of synthetic STIX-like
rule alerts using public TEST-NET addresses, correlates them through the normal
in-memory index, builds schema-valid template reports, and applies the same
compact JSON serialization used by the Kafka publisher. It needs no Kafka,
Event Store, use-case data, or external network access.

Run the same harness once for each revision. The script itself can live in the
newer checkout; `PYTHONPATH` selects the service implementation under test and
`--config` selects that checkout's configuration:

```bash
# current checkout
PYTHONPATH=src .venv/bin/python scripts/benchmark_service_time.py \
  --revision <current-sha> --alerts 60 --trace-events 8 --repeats 3 --correlated \
  > /tmp/xai-service-time-current.json

# baseline checkout copied or worktreed at /path/to/baseline
PYTHONPATH=/path/to/baseline/src .venv/bin/python scripts/benchmark_service_time.py \
  --config /path/to/baseline/config/secanod-xai.yaml \
  --revision <baseline-sha> --alerts 60 --trace-events 8 --repeats 3 --correlated \
  > /tmp/xai-service-time-baseline.json
```

Use `--uncorrelated` for a control burst in which alerts share no endpoint, and
raise `--trace-events` to exercise large correlated reports and the report-size
guard. Use `--workers` (default 1) to run the same deterministic burst through
parallel in-process report workers; the input section records the worker count.
The JSON output reports mean, median, tail and maximum per-alert service time
plus serialized report sizes and failure/degradation counts. These are
measurements for comparison between revisions and worker configurations, not
performance targets.

The harness deliberately excludes Kafka broker/network latency, consumer
queueing, offset commits and Event Store HTTP latency. It therefore isolates
the report-building pipeline. End-to-end Kafka latency additionally includes
the documented bounded handoff queue (`kafka.processing_queue_size`),
`kafka.report_workers`, and the post-publication offset commit safety behavior;
those are integration concerns
and must be measured in an owned test deployment, never against shared local
brokers.
