from __future__ import annotations

import asyncio
import json

import pytest
from pydantic import ValidationError

from secanod_api_gateway import feedback as feedback_module
from secanod_api_gateway.feedback import (
    AlertFeedback,
    FeedbackInputError,
    FeedbackPublisher,
    FeedbackPublishError,
    build_feedback_envelope,
)
from tests.conftest import FakeProducer, make_config


def false_positive(**changes):
    body = {
        "feedbackId": "fb-test-fp",
        "type": "false_positive",
        "alertId": "bundle--11111111-1111-4111-8111-111111111111",
        "reason": "benign scanner",
        "operator": "analyst-1",
    }
    body.update(changes)
    return body


def false_negative(**changes):
    body = {
        "feedbackId": "fb-test-fn",
        "type": "false_negative",
        "window": {"start": "2023-05-09T00:00:00Z", "end": "2023-05-09T00:05:00Z"},
        "entity": {"ip": "192.0.2.20"},
        "expected": {"ruleId": "20"},
        "evidenceRef": "evidence://synthetic/fn",
        "operator": "analyst-1",
    }
    body.update(changes)
    return body


def test_false_positive_feedback_builds_documented_envelope():
    envelope = build_feedback_envelope(AlertFeedback.model_validate(false_positive()), "UC5")

    assert envelope["eventType"] == "AlertFeedbackSubmitted"
    assert envelope["eventSource"] == "secanod.gateway"
    assert envelope["specVersion"] == "1.0"
    assert envelope["eventId"]
    assert envelope["timestamp"].endswith("Z")
    assert envelope["payload"]["feedbackId"] == "fb-test-fp"
    assert envelope["payload"]["uc"] == "UC5"
    assert envelope["payload"]["type"] == "false_positive"
    assert envelope["payload"]["alertId"] == false_positive()["alertId"]
    assert envelope["payload"]["reason"] == "benign scanner"


def test_false_negative_feedback_builds_payload_with_window_entity_expected_and_evidence():
    envelope = build_feedback_envelope(AlertFeedback.model_validate(false_negative()), "UC5")

    payload = envelope["payload"]
    assert payload["window"] == {"start": "2023-05-09T00:00:00Z", "end": "2023-05-09T00:05:00Z"}
    assert payload["entity"] == {"ip": "192.0.2.20"}
    assert payload["expected"] == {"ruleId": "20"}
    assert payload["evidenceRef"] == "evidence://synthetic/fn"


def test_feedback_id_is_generated_when_omitted():
    body = false_positive()
    del body["feedbackId"]
    envelope = build_feedback_envelope(AlertFeedback.model_validate(body), "UC5")

    assert envelope["payload"]["feedbackId"].startswith("fb-")


def test_false_negative_window_treats_naive_datetimes_as_utc():
    body = false_negative(window={"start": "2023-05-09T00:00:00", "end": "2023-05-09T00:05:00Z"})
    envelope = build_feedback_envelope(AlertFeedback.model_validate(body), "UC5")

    assert envelope["payload"]["window"] == {
        "start": "2023-05-09T00:00:00Z",
        "end": "2023-05-09T00:05:00Z",
    }


def test_feedback_text_round_trips_markup_quotes_and_non_ascii():
    reason = 'quoted "benign" <scanner> — café'
    envelope = build_feedback_envelope(AlertFeedback.model_validate(false_positive(reason=reason)), "UC5")

    encoded = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False)
    assert envelope["payload"]["reason"] == reason
    assert "café" in encoded


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (false_positive(alertId=None), "alertId"),
        (false_positive(reason=None), "reason"),
        (false_negative(window=None), "window"),
        (false_negative(entity=None), "entity"),
        (false_negative(expected=None), "expected"),
        (false_negative(evidenceRef=None), "evidenceRef"),
    ],
)
def test_feedback_requires_fields_for_its_type(body, message):
    with pytest.raises(ValidationError, match=message):
        AlertFeedback.model_validate(body)


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (
            false_negative(window={"start": "2023-05-09T00:05:00Z", "end": "2023-05-09T00:00:00Z"}),
            "end must not precede",
        ),
        (false_negative(entity={}), "ip or assetId"),
        (false_negative(expected={}), "ruleId or mitre"),
        (false_positive(dataClass="private"), "dataClass"),
        (false_positive(eventType="AlertFeedbackSubmitted"), "extra"),
    ],
)
def test_feedback_rejects_invalid_boundary_values(body, message):
    with pytest.raises(ValidationError, match=message):
        AlertFeedback.model_validate(body)


def test_feedback_accepts_documented_maximum_text_lengths():
    false_positive_body = false_positive(
        feedbackId="f" * 128,
        uc="U" * 128,
        alertId="a" * 256,
        reason="r" * 4000,
        operator="o" * 128,
    )
    false_negative_body = false_negative(
        feedbackId="f" * 128,
        entity={"ip": "i" * 256, "assetId": "a" * 256},
        expected={"ruleId": "r" * 128, "mitre": "m" * 128},
        evidenceRef="e" * 1024,
        operator="o" * 128,
        reason="r" * 4000,
    )

    AlertFeedback.model_validate(false_positive_body)
    AlertFeedback.model_validate(false_negative_body)


@pytest.mark.parametrize(
    ("body", "limit"),
    [
        (false_positive(feedbackId="f" * 129), 128),
        (false_positive(uc="u" * 129), 128),
        (false_positive(operator="o" * 129), 128),
        (false_positive(alertId="a" * 257), 256),
        (false_positive(reason="r" * 4001), 4000),
        (false_negative(entity={"ip": "i" * 257}), 256),
        (false_negative(entity={"assetId": "a" * 257}), 256),
        (false_negative(expected={"ruleId": "r" * 129}), 128),
        (false_negative(expected={"mitre": "m" * 129}), 128),
        (false_negative(evidenceRef="e" * 1025), 1024),
    ],
    ids=[
        "feedbackId",
        "uc",
        "operator",
        "alertId",
        "reason",
        "entity.ip",
        "entity.assetId",
        "expected.ruleId",
        "expected.mitre",
        "evidenceRef",
    ],
)
def test_feedback_rejects_oversized_text_fields(body, limit):
    with pytest.raises(ValidationError, match=f"at most {limit}"):
        AlertFeedback.model_validate(body)


def test_feedback_uc_must_match_gateway_uc():
    with pytest.raises(FeedbackInputError, match="must match"):
        build_feedback_envelope(AlertFeedback.model_validate(false_positive(uc="UC1")), "UC5")


async def test_feedback_publisher_publishes_envelope_and_reuses_producer(monkeypatch):
    created = []

    def factory(config):
        producer = FakeProducer()
        created.append(producer)
        return producer

    monkeypatch.setattr(feedback_module, "create_producer", factory)
    publisher = FeedbackPublisher(make_config())
    envelope = build_feedback_envelope(AlertFeedback.model_validate(false_positive()), "UC5")

    await publisher.publish(envelope)
    await publisher.publish(envelope)
    await publisher.close()

    assert len(created) == 1
    assert len(created[0].sent) == 2
    topic, payload = created[0].sent[0]
    assert topic == "secanod.int.feedback"
    assert json.loads(payload.decode("utf-8"))["payload"]["feedbackId"] == "fb-test-fp"
    assert created[0].stopped is True


async def test_feedback_publisher_resets_failed_producer_and_retries_with_a_new_one(monkeypatch):
    created = []

    def factory(config):
        producer = FakeProducer()
        created.append(producer)
        return producer

    async def fail_send(producer):
        raise RuntimeError("broker unavailable")

    monkeypatch.setattr(feedback_module, "create_producer", factory)
    publisher = FeedbackPublisher(make_config())
    envelope = build_feedback_envelope(AlertFeedback.model_validate(false_positive()), "UC5")

    await publisher.publish(envelope)
    created[0].on_send = fail_send
    with pytest.raises(FeedbackPublishError, match="publication unavailable"):
        await publisher.publish(envelope)
    assert created[0].stopped is True

    await publisher.publish(envelope)
    await publisher.close()

    assert len(created) == 2
    assert len(created[1].sent) == 1


async def test_feedback_publisher_close_prevents_later_publication(monkeypatch):
    monkeypatch.setattr(feedback_module, "create_producer", lambda config: FakeProducer())
    publisher = FeedbackPublisher(make_config())
    await publisher.close()

    with pytest.raises(FeedbackPublishError, match="closed"):
        await publisher.publish(
            build_feedback_envelope(AlertFeedback.model_validate(false_positive()), "UC5")
        )


async def test_feedback_publisher_maps_producer_factory_failure(monkeypatch):
    def factory(config):
        raise RuntimeError("invalid kafka configuration")

    monkeypatch.setattr(feedback_module, "create_producer", factory)
    publisher = FeedbackPublisher(make_config())

    with pytest.raises(FeedbackPublishError, match="publisher unavailable"):
        await publisher.publish(
            build_feedback_envelope(AlertFeedback.model_validate(false_positive()), "UC5")
        )


async def test_cancelling_one_publish_does_not_cancel_shared_producer_start(monkeypatch):
    class SlowProducer(FakeProducer):
        def __init__(self):
            super().__init__()
            self.start_begun = asyncio.Event()
            self.release_start = asyncio.Event()

        async def start(self):
            self.start_begun.set()
            await self.release_start.wait()
            await super().start()

    producer = SlowProducer()
    monkeypatch.setattr(feedback_module, "create_producer", lambda config: producer)
    publisher = FeedbackPublisher(make_config())
    envelope = build_feedback_envelope(AlertFeedback.model_validate(false_positive()), "UC5")

    first = asyncio.create_task(publisher.publish(envelope))
    await asyncio.wait_for(producer.start_begun.wait(), timeout=1)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    assert producer.started is False

    producer.release_start.set()
    await publisher.publish(envelope)
    await publisher.close()

    assert producer.started is True
    assert len(producer.sent) == 1
