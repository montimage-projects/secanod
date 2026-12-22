"""Opt-in slow check: a delivery longer than the default gate window.

Renders the real compose files and runs the real broker, producer image,
producer health check and llm-engine `depends_on` condition in a private
Compose project; only the Engine itself is a stub. A broker producer quota
stretches delivery past the default window on any host.

Run with `make test-delivery-gate` (about six minutes, needs Docker).
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("SECANOD_INT_GATE_TEST") != "1",
    reason="slow Docker check: run `make test-delivery-gate`",
)

INTEGRATION_DIR = Path(__file__).parents[1]
GENERATOR = Path(__file__).with_name("synthetic_native_reports.py")
MANIFEST = "/work/probe-events-manifest.json"
REPORTS = 100_000
# About 37 MB of envelopes, so delivery lasts over three minutes at this rate.
PRODUCER_BYTE_RATE = 180_000
RAISED_RETRIES = 300


def run(command: list[str], *, timeout: float = 120, check: bool = True, **kwargs: Any):
    result = subprocess.run(
        command, check=False, capture_output=True, text=True, timeout=timeout, **kwargs
    )
    if check and result.returncode != 0:
        raise AssertionError(f"{' '.join(command)} failed: {result.stderr[-2000:]}")
    return result


def render(retries: int | None) -> dict[str, Any]:
    """The real compose files, interpolated with or without the window variable."""
    environment = dict(os.environ)
    environment.pop("PROBE_EVENTS_GATE_RETRIES", None)
    environment.setdefault("GATEWAY_AUTH_KEYS_JSON", "[]")
    if retries is not None:
        environment["PROBE_EVENTS_GATE_RETRIES"] = str(retries)
    command = ["docker", "compose", "--profile", "probe-events"]
    command += ["-f", "compose.yaml", "-f", "compose.probe-events.yaml"]
    command += ["config", "--format", "json"]
    return json.loads(run(command, cwd=INTEGRATION_DIR, env=environment).stdout)


def gate_project(rendered: dict[str, Any], name: str) -> dict[str, Any]:
    """Broker, producer and a stub Engine, with no fixed names or host ports."""
    broker = dict(rendered["services"]["broker"])
    producer = dict(rendered["services"]["probe-events"])
    for service in (broker, producer):
        for key in ("container_name", "ports", "networks", "profiles"):
            service.pop(key, None)
    producer["image"] = f"{name}-probe-events:local"
    producer["depends_on"] = {"broker": producer["depends_on"]["broker"]}
    engine = {
        "image": producer["image"],
        "pull_policy": "never",
        "command": ["python", "-c", "import time; time.sleep(3600)"],
        "depends_on": rendered["services"]["llm-engine"]["depends_on"],
    }
    return {
        "services": {"broker": broker, "probe-events": producer, "llm-engine": engine},
        "volumes": {"kafka-data": {}, "replay-data": {}},
    }


class GateStack:
    def __init__(self, name: str, directory: Path) -> None:
        self.name = name
        self.file = directory / "compose.json"

    def configure(self, retries: int | None) -> dict[str, Any]:
        project = gate_project(render(retries), self.name)
        self.file.write_text(json.dumps(project), encoding="utf-8")
        return project["services"]["probe-events"]["healthcheck"]

    def compose(self, *arguments: str, **kwargs: Any):
        command = ["docker", "compose", "-p", self.name, "-f", str(self.file)]
        return run([*command, *arguments], **kwargs)

    def producer_python(self, *arguments: str, **kwargs: Any):
        """Run Python on the replay volume in a one-off producer container."""
        return self.compose(
            "run", "--rm", "-T", "--no-deps", "probe-events", "python", *arguments, **kwargs
        )

    def seed_stale_manifest(self) -> None:
        stale = '{"replayId": "earlier-run", "delivered": 1}'
        self.producer_python(
            "-c", f"from pathlib import Path; Path({MANIFEST!r}).write_text({stale!r})"
        )

    def state(self, service: str) -> dict[str, Any]:
        container = self.compose("ps", "-a", "-q", service).stdout.strip()
        assert container, f"no container for {service}"
        inspected = run(["docker", "inspect", container, "--format", "{{json .State}}"])
        return json.loads(inspected.stdout)


@pytest.fixture
def stack(tmp_path):
    name = os.environ.get("SECANOD_INT_GATE_PROJECT") or f"secanod-int-gate-{uuid.uuid4().hex[:8]}"
    gate = GateStack(name, tmp_path)
    gate.configure(None)
    try:
        yield gate
    finally:
        gate.compose("down", "-v", "--remove-orphans", timeout=180, check=False)
        run(["docker", "image", "rm", f"{name}-probe-events:local"], check=False)


def seconds(duration: str) -> float:
    """Parse the whole-second durations `docker compose config` emits here."""
    assert duration.endswith("s") and duration[:-1].isdigit(), duration
    return float(duration[:-1])


def epoch(docker_time: str) -> float:
    return datetime.fromisoformat(docker_time).timestamp()


def test_delivery_longer_than_default_window_starts_in_order(stack):
    healthcheck = stack.configure(None)
    default_window = seconds(healthcheck["start_period"]) + healthcheck["retries"] * seconds(
        healthcheck["interval"]
    )

    stack.compose("build", "probe-events", timeout=600)
    stack.compose("up", "-d", "--wait", "broker", timeout=180)
    stack.compose(
        "exec", "-T", "broker", "/opt/kafka/bin/kafka-configs.sh",
        "--bootstrap-server", "127.0.0.1:9092", "--alter",
        "--add-config", f"producer_byte_rate={PRODUCER_BYTE_RATE}",
        "--entity-type", "clients", "--entity-default",
    )
    stack.producer_python(
        "-", "/work", str(REPORTS), input=GENERATOR.read_text(encoding="utf-8")
    )

    # Control: with the default window the gate gives up mid-delivery.
    stack.seed_stale_manifest()
    started = time.monotonic()
    control = stack.compose("up", "-d", "--wait", timeout=default_window + 120, check=False)
    control_seconds = time.monotonic() - started
    print(f"default window {default_window:.0f}s: up failed after {control_seconds:.0f}s")
    assert control.returncode != 0, "delivery fitted in the default window"
    assert "unhealthy" in control.stderr
    assert stack.state("probe-events")["Status"] == "running"
    assert stack.state("llm-engine")["Status"] == "created"

    # Same input, raised window.
    stack.compose("rm", "-s", "-f", "probe-events", "llm-engine")
    stack.configure(RAISED_RETRIES)
    stack.seed_stale_manifest()
    stack.compose("up", "-d", "--wait", timeout=900)

    read_manifest = (
        "import json, os; "
        f"data = json.load(open({MANIFEST!r})); "
        "data.pop('eventIds'); "
        f"data['mtime'] = os.stat({MANIFEST!r}).st_mtime; "
        "print(json.dumps(data))"
    )
    manifest = json.loads(
        stack.compose("exec", "-T", "probe-events", "python", "-c", read_manifest).stdout
    )
    producer = stack.state("probe-events")
    engine = stack.state("llm-engine")
    delivery_seconds = manifest["mtime"] - epoch(producer["StartedAt"])
    engine_delay = epoch(engine["StartedAt"]) - manifest["mtime"]
    print(
        f"raised window: delivery took {delivery_seconds:.0f}s, "
        f"llm-engine started {engine_delay:.1f}s after the manifest"
    )

    assert manifest["replayId"] == "synthetic-gate-replay"
    assert manifest["read"] == manifest["published"] == manifest["delivered"] == REPORTS
    assert manifest["failed"] == 0
    assert delivery_seconds > default_window
    assert engine["Status"] == "running"
    assert engine_delay >= 0
