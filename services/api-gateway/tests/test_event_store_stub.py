from __future__ import annotations

import pytest

from secanod_api_gateway.feedback import AlertFeedback, build_feedback_envelope
from secanod_api_gateway.stubs.event_store import InMemoryEventStoreStub, UnknownFeedbackAlertError
from tests.conftest import load_fixture


def make_envelope(body):
    return build_feedback_envelope(AlertFeedback.model_validate(body), "UC5")


def fp_body(alert_id, feedback_id="fb-stub-fp"):
    return {
        "feedbackId": feedback_id,
        "type": "false_positive",
        "alertId": alert_id,
        "reason": "benign scanner",
    }


def fn_body(rule_id="20", feedback_id="fb-stub-fn"):
    return {
        "feedbackId": feedback_id,
        "type": "false_negative",
        "window": {"start": "2023-05-09T00:00:00Z", "end": "2023-05-09T00:05:00Z"},
        "entity": {"ip": "192.0.2.20"},
        "expected": {"ruleId": rule_id},
        "evidenceRef": "evidence://synthetic/fn",
    }


def seeded_store():
    store = InMemoryEventStoreStub("UC5")
    bundle = load_fixture()
    store.add(bundle)
    return store, bundle


def test_false_positive_feedback_is_idempotent_and_visible_under_alert_rule():
    store, bundle = seeded_store()
    envelope = make_envelope(fp_body(bundle["id"]))

    assert store.add_feedback(envelope) is True
    assert store.add_feedback(envelope) is False

    summary = store.feedback_summary("20", uc="UC5")
    assert summary["counts"] == {"falsePositive": 1, "falseNegative": 0, "total": 1}
    assert summary["count"] == 1
    assert summary["items"][0]["feedbackId"] == "fb-stub-fp"
    assert summary["items"][0]["alertId"] == bundle["id"]
    assert summary["items"][0]["ruleId"] == "20"


def test_false_negative_feedback_is_visible_under_expected_rule_with_uc_filter():
    store, _bundle = seeded_store()
    assert store.add_feedback(make_envelope(fn_body())) is True

    summary = store.feedback_summary("20", uc="UC5")
    assert summary["counts"] == {"falsePositive": 0, "falseNegative": 1, "total": 1}
    assert summary["items"][0]["payload"]["entity"] == {"ip": "192.0.2.20"}
    assert store.feedback_summary("20", uc="UC9")["counts"]["total"] == 0
    assert store.feedback_summary("21", uc="UC5")["counts"]["total"] == 0


def test_false_positive_feedback_rejects_unknown_alert_reference():
    store, _bundle = seeded_store()
    with pytest.raises(UnknownFeedbackAlertError, match="unknown alert"):
        store.add_feedback(make_envelope(fp_body("bundle--missing")))


def test_feedback_contract_rejects_missing_reason_and_bad_window():
    store, bundle = seeded_store()
    missing_reason = make_envelope(fp_body(bundle["id"]))
    del missing_reason["payload"]["reason"]
    with pytest.raises(ValueError, match="reason"):
        store.add_feedback(missing_reason)

    bad_window = make_envelope(fn_body())
    bad_window["payload"]["window"] = {"start": "2023-05-09T00:05:00Z", "end": "2023-05-09T00:00:00Z"}
    with pytest.raises(ValueError, match="end must not precede"):
        store.add_feedback(bad_window)
