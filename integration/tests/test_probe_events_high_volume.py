from __future__ import annotations

import json
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

import pytest
from confluent_kafka import Consumer, KafkaError, TopicPartition
from conftest import KAFKA_BOOTSTRAP

REPORT_COUNT = 250_000
MAX_PRODUCER_RSS_KIB = 128 * 1024
FLOOD_MANIFEST = "/work/probe-events-flood-manifest.json"
FLOOD_REPLAY_ID_FILE = "/work/probe-events-flood-replay-id"
FLOOD_HWM_FILE = "/work/probe-events-flood-hwm-kb"
PRODUCER_CONTAINER = "secanod-int-probe-events"
PRODUCER_IMAGE = "secanod-int-probe-events:local"
REPLAY_VOLUME = "secanod-int_replay-data"
INTEGRATION_NETWORK = "secanod-int"


def docker_result(command: list[str], *, input_text: str | None = None, timeout: int = 60):
    return subprocess.run(
        command,
        input=input_text,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def consume_event_ids(topic: str, expected: int, timeout: float = 180.0) -> tuple[int, set[str]]:
    consumer = Consumer(
        {
            "bootstrap.servers": KAFKA_BOOTSTRAP,
            "group.id": f"secanod-int-flood-test-{uuid.uuid4()}",
            "auto.offset.reset": "earliest",
            "enable.auto.commit": False,
            "session.timeout.ms": 6000,
        }
    )
    total = 0
    event_ids: set[str] = set()
    deadline = time.monotonic() + timeout
    idle_since = time.monotonic()
    try:
        metadata = consumer.list_topics(timeout=10)
        topic_metadata = metadata.topics.get(topic)
        assert topic_metadata is not None and topic_metadata.error is None, f"missing topic {topic}"
        consumer.assign([TopicPartition(topic, partition) for partition in topic_metadata.partitions])
        while time.monotonic() < deadline:
            message = consumer.poll(0.5)
            if message is None:
                if total >= expected and time.monotonic() - idle_since >= 2:
                    break
                continue
            if message.error():
                if message.error().code() in {
                    KafkaError.UNKNOWN_TOPIC_OR_PART,
                    KafkaError.LEADER_NOT_AVAILABLE,
                }:
                    continue
                raise AssertionError(f"Kafka error on {topic}: {message.error()}")
            idle_since = time.monotonic()
            total += 1
            event_ids.add(str(json.loads(message.value().decode("utf-8"))["eventId"]))
        else:
            raise AssertionError(f"did not finish consuming {expected} messages within {timeout:.0f}s")
        if total < expected:
            raise AssertionError(f"consumed only {total} of {expected} messages from {topic}")
        return total, event_ids
    finally:
        consumer.close()


def test_probe_events_applies_backpressure_to_high_volume_native_reports() -> None:
    exists = docker_result(["docker", "inspect", PRODUCER_CONTAINER, "--format", "{{.State.Status}}"])
    if exists.returncode != 0:
        pytest.skip("probe-events is not running in this synthetic-input stack")

    replay_id = f"flood-{uuid.uuid4().hex}"
    topic = f"secanod.int.events.flood-{uuid.uuid4().hex}"
    generation = f'''
from pathlib import Path
replay_id = {replay_id!r}
count = {REPORT_COUNT}
root = Path("/work/probe") / replay_id
root.mkdir(parents=True, exist_ok=False)
with (root / "flood_0_data.csv").open("w", encoding="utf-8", newline="") as output:
    for index in range(count):
        timestamp = f"{{1700000000 + index * 0.001:.6f}}"
        if index % 2:
            output.write(
                "100,3,integration-flood," + timestamp + ",1,0,99.178.354.0,99.178.354.0,"
                "10,500,5,250,5,250,0,0,0,1," + timestamp + ",198.18.0.10,192.0.2.20,"
                "02:00:00:00:00:10,02:00:00:00:00:20,1,8080,40000\\n"
            )
        else:
            output.write(
                "1000,3,integration-flood," + timestamp +
                ",ip-event,198.18.0.1,0,198.18.0.1,99.178.354.0\\n"
            )
Path({FLOOD_REPLAY_ID_FILE!r}).write_text(replay_id + "\\n", encoding="utf-8")
'''
    generated = docker_result(
        ["docker", "exec", "-i", PRODUCER_CONTAINER, "python", "-"],
        input_text=generation,
        timeout=120,
    )
    assert generated.returncode == 0, generated.stderr

    wrapper = f'''
import resource
import subprocess
import sys
from pathlib import Path
command = [
    sys.executable,
    "/opt/probe-events/produce.py",
    "--probe-reports", "/work/probe",
    "--replay-id-file", {FLOOD_REPLAY_ID_FILE!r},
    "--manifest", {FLOOD_MANIFEST!r},
    "--bootstrap", "broker:9092",
    "--topic", {topic!r},
    "--flush-timeout", "120",
]
completed = subprocess.run(command, check=False)
peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
Path({FLOOD_HWM_FILE!r}).write_text(str(peak) + "\\n", encoding="utf-8")
raise SystemExit(completed.returncode)
'''
    producer_name = f"secanod-int-probe-events-flood-{uuid.uuid4().hex[:12]}"
    try:
        produced = docker_result(
            [
                "docker",
                "run",
                "--rm",
                "-i",
                "--name",
                producer_name,
                "--network",
                INTEGRATION_NETWORK,
                "-v",
                f"{REPLAY_VOLUME}:/work",
                PRODUCER_IMAGE,
                "python",
                "-",
            ],
            input_text=wrapper,
            timeout=300,
        )
    finally:
        subprocess.run(["docker", "rm", "-f", producer_name], check=False, capture_output=True)
    assert produced.returncode == 0, produced.stdout + produced.stderr

    with tempfile.TemporaryDirectory() as temporary_directory:
        local_manifest = Path(temporary_directory) / "manifest.json"
        copied = docker_result(
            ["docker", "cp", f"{PRODUCER_CONTAINER}:{FLOOD_MANIFEST}", str(local_manifest)]
        )
        assert copied.returncode == 0, copied.stderr
        manifest = json.loads(local_manifest.read_text(encoding="utf-8"))

    hwm = docker_result(
        ["docker", "exec", PRODUCER_CONTAINER, "cat", FLOOD_HWM_FILE]
    )
    assert hwm.returncode == 0, hwm.stderr
    peak_rss_kib = int(hwm.stdout.strip())

    assert manifest["topic"] == topic
    assert manifest["read"] == manifest["published"] == manifest["produced"] == REPORT_COUNT
    assert manifest["delivered"] == REPORT_COUNT
    assert manifest["failed"] == 0
    assert manifest["droppedUnsupportedOrMalformed"] == 0
    assert len(manifest["eventIds"]) == len(set(manifest["eventIds"])) == REPORT_COUNT
    assert set(manifest["reportTypes"]) == {100, 1000}
    for report_type in ("100", "1000"):
        count = manifest["reportTypeCounts"][report_type]
        assert count == {
            "read": REPORT_COUNT // 2,
            "published": REPORT_COUNT // 2,
            "delivered": REPORT_COUNT // 2,
            "failed": 0,
        }
    assert manifest["producerQueue"] == {
        "queue.buffering.max.messages": 10_000,
        "queue.buffering.max.kbytes": 32_768,
    }

    consumed, consumed_ids = consume_event_ids(topic, REPORT_COUNT)
    assert consumed == REPORT_COUNT
    assert len(consumed_ids) == REPORT_COUNT, "duplicate or missing eventIds on the flood topic"
    assert consumed_ids == set(manifest["eventIds"])
    assert peak_rss_kib <= MAX_PRODUCER_RSS_KIB, (
        f"producer peak RSS was {peak_rss_kib} KiB, over the {MAX_PRODUCER_RSS_KIB} KiB bound"
    )
