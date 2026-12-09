"""Publish committed STIX fixtures to Kafka for local POC end-to-end tests."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
from pathlib import Path

from aiokafka import AIOKafkaProducer

logger = logging.getLogger(__name__)


async def publish_fixtures(bootstrap: str, topic: str, fixtures: Path) -> int:
    files = await asyncio.to_thread(lambda: sorted(fixtures.glob("*.json")))
    if not files:
        raise ValueError(f"no fixture JSON files in {fixtures}")
    producer = AIOKafkaProducer(bootstrap_servers=bootstrap, enable_idempotence=True)
    last_error: Exception | None = None
    for _ in range(30):
        try:
            await producer.start()
            break
        except Exception as exc:
            last_error = exc
            await asyncio.sleep(1)
    else:
        raise ConnectionError(f"cannot connect to Kafka at {bootstrap}: {last_error}")
    try:
        for path in files:
            text = await asyncio.to_thread(path.read_text, encoding="utf-8")
            bundle = json.loads(text)
            raw = json.dumps(bundle, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            await producer.send_and_wait(topic, raw)
            logger.info("published %s to %s", path.name, topic)
    finally:
        await producer.stop()
    return len(files)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bootstrap", default="127.0.0.1:9092")
    parser.add_argument("--topic", default="secanod.int.rule-alerts")
    parser.add_argument("--fixtures", default="fixtures/stix/d1")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    count = asyncio.run(publish_fixtures(args.bootstrap, args.topic, Path(args.fixtures)))
    print(f"published {count} fixture alerts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
