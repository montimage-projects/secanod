import json
import sys
from types import ModuleType

import pytest

from secanod_llm_engine.publishing import KafkaPublisher


def test_kafka_publisher_requires_the_kafka_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "confluent_kafka", None)
    with pytest.raises(RuntimeError, match=r"secanod-llm-engine\[kafka\]"):
        KafkaPublisher("broker:9092")


def test_kafka_publisher_produces_canonical_json(monkeypatch):
    produced = []

    class FakeProducer:
        def __init__(self, settings):
            produced.append(("config", settings))

        def produce(self, topic, value, callback=None):
            produced.append(("produce", topic, value))
            if callback is not None:
                callback(None, None)

        def poll(self, timeout):
            produced.append(("poll", timeout))

        def flush(self, timeout=None):
            produced.append(("flush", timeout))
            return 0

    module = ModuleType("confluent_kafka")
    module.Producer = FakeProducer
    monkeypatch.setitem(sys.modules, "confluent_kafka", module)
    publisher = KafkaPublisher("broker:9092")
    publisher.publish("secanod.int.detections", {"b": 1, "a": [1, 2]})
    publisher.flush()
    assert produced[0] == ("config", {"bootstrap.servers": "broker:9092"})
    assert produced[1] == ("produce", "secanod.int.detections", b'{"a":[1,2],"b":1}')
    assert json.loads(produced[1][2]) == {"a": [1, 2], "b": 1}
    assert produced[2:] == [("poll", 0), ("flush", 10)]


def test_kafka_publisher_reports_delivery_errors(monkeypatch):
    class FailingProducer:
        def __init__(self, settings):
            pass

        def produce(self, topic, value, callback=None):
            callback("broker unavailable", None)

        def poll(self, timeout):
            pass

        def flush(self, timeout=None):
            return 0

    module = ModuleType("confluent_kafka")
    module.Producer = FailingProducer
    monkeypatch.setitem(sys.modules, "confluent_kafka", module)
    publisher = KafkaPublisher("broker:9092")
    publisher.publish("secanod.int.detections", {"a": 1})
    with pytest.raises(RuntimeError, match="broker unavailable"):
        publisher.flush()
