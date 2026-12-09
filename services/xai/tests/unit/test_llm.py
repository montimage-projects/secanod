from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from secanod_xai.bus import InMemoryBus
from secanod_xai.intake import load_inputs
from secanod_xai.llm import ExternalLLMRefused, LLMGenerator
from secanod_xai.models import Alert, AlertKind, EvidenceBundle, EvidenceItem, RootCause
from secanod_xai.service import XaiService

FIXTURES = Path("tests/fixtures")


def _llm_response(request: httpx.Request, what_text: str = "Evidence-backed explanation") -> httpx.Response:
    payload = json.loads(request.content)
    evidence = payload["messages"][1]["content"]
    user_data = json.loads(evidence)
    first_evidence = user_data["evidence"][0]["id"]
    template_next = user_data["templateDraft"].get("nextStep", {})
    linked = {"text": "Evidence-backed explanation", "evidenceIds": [first_evidence]}
    what = {"text": what_text, "evidenceIds": [first_evidence]}
    content = {
        "what": what,
        "whyItMatters": linked,
        "signals": [
            {
                "name": "rule trace",
                "text": "The rule trace is the key signal",
                "evidenceIds": [first_evidence],
            }
        ],
        "relatedAlerts": {"items": [], "evidenceIds": [first_evidence]},
        "nextStep": {
            "text": "Inspect the evidence before responding",
            "evidenceIds": [first_evidence],
            "playbookRef": template_next.get("playbookRef"),
            "reasonIfNone": template_next.get("reasonIfNone"),
        },
        "rootCause": {
            "label": "heartbeat-flood",
            "summary": "The evidence supports a heartbeat flood",
            "evidenceIds": [first_evidence],
        },
    }
    return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(content)}}]})


def _service_in_llm_mode(config, client):
    llm_config = replace(config.llm, base_url="http://127.0.0.1:8801/v1")
    cfg = replace(config, mode="llm", llm=llm_config)
    service = XaiService(cfg, publisher=InMemoryBus())
    service.llm_generator = LLMGenerator(cfg.llm, client=client)
    return service


def test_llm_mode_accepts_evidence_linked_json(config):
    client = httpx.Client(transport=httpx.MockTransport(_llm_response))
    service = _service_in_llm_mode(config, client)
    alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]
    report = service.process_alert(alert)
    payload = report["payload"]
    assert payload["mode"] == "llm"
    assert "ev-" in payload["elements"]["what"]
    assert all("evidenceId" in signal for signal in payload["elements"]["signals"])
    assert "ev-" in payload["rootCause"]["summary"]
    client.close()


def test_llm_timeout_falls_back_to_template(config):
    def timeout(_request):
        raise httpx.ConnectTimeout("timed out")

    client = httpx.Client(transport=httpx.MockTransport(timeout))
    service = _service_in_llm_mode(config, client)
    alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]
    report = service.process_alert(alert)
    payload = report["payload"]
    assert payload["mode"] == "template"
    assert "fallback" in payload["fallbackReason"]
    client.close()


def test_unlinked_llm_claim_is_rejected_and_falls_back(config):
    def bad_response(request):
        payload = json.loads(request.content)
        evidence = payload["messages"][1]["content"]
        user_data = json.loads(evidence)
        template_next = user_data["templateDraft"].get("nextStep", {})
        content = {
            "what": {"text": "Unlinked claim", "evidenceIds": []},
            "whyItMatters": {"text": "x", "evidenceIds": ["ev-1"]},
            "signals": [],
            "relatedAlerts": {"items": [], "evidenceIds": []},
            "nextStep": {
                "text": "x",
                "evidenceIds": ["ev-1"],
                "playbookRef": template_next.get("playbookRef"),
                "reasonIfNone": template_next.get("reasonIfNone"),
            },
            "rootCause": {"label": "x", "summary": "x", "evidenceIds": ["ev-1"]},
        }
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(content)}}]})

    client = httpx.Client(transport=httpx.MockTransport(bad_response))
    service = _service_in_llm_mode(config, client)
    alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]
    report = service.process_alert(alert)
    assert report["payload"]["mode"] == "template"
    assert "what has missing or unknown evidence ids" in report["payload"]["fallbackReason"]
    client.close()


def test_external_llm_endpoint_is_refused_by_default(config):
    external = replace(config.llm, base_url="https://llm.example.invalid/v1", allow_external=False)
    generator = LLMGenerator(
        external, client=httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200)))
    )
    alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]
    cfg = replace(config, llm=external)
    service = XaiService(cfg, publisher=InMemoryBus())
    evidence = service.evidence_builder.build(
        alert, __import__("secanod_xai.evidence", fromlist=["InMemoryAlertIndex"]).InMemoryAlertIndex([alert])
    )
    root = service.root_cause_analyser.analyse(alert, evidence)
    try:
        generator.generate(alert, evidence, {}, root)
    except ExternalLLMRefused:
        pass
    else:
        raise AssertionError("external endpoint was not refused")


def _external_service(config, client, **llm_changes):
    external = replace(config.llm, base_url="https://llm.example.invalid/v1", **llm_changes)
    cfg = replace(config, mode="llm", llm=external)
    service = XaiService(cfg, publisher=InMemoryBus())
    service.llm_generator = LLMGenerator(cfg.llm, client=client)
    return service


def test_external_llm_is_refused_when_allowed_but_not_anonymised(config):
    calls = []

    def handler(request):
        calls.append(request)
        return _llm_response(request)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    service = _external_service(config, client, allow_external=True, anonymize_external=False)
    alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]

    report = service.process_alert(alert)

    assert report["payload"]["mode"] == "template"
    assert "XAI_LLM_ANONYMIZE_EXTERNAL" in report["payload"]["fallbackReason"]
    assert calls == []


def test_secanod_06_ac3_external_llm_payload_is_anonymised(config):
    captured = []

    def handler(request):
        captured.append(json.loads(request.content))
        return _llm_response(request)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    service = _external_service(config, client, allow_external=True, anonymize_external=True)
    alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]

    report = service.process_alert(alert)

    assert report["payload"]["mode"] == "llm"
    assert len(captured) == 1
    user_payload = json.loads(captured[0]["messages"][1]["content"])
    serialized = json.dumps(user_payload, sort_keys=True)
    for sensitive in (alert.alert_id, alert.uc, alert.source_ip, alert.destination_ip):
        assert sensitive not in serialized
    assert user_payload["alert"]["id"].startswith("<alert-")
    assert user_payload["alert"]["uc"].startswith("<uc-")
    assert user_payload["evidence"][0]["id"] == "ev-1"
    assert user_payload["evidence"][0]["timestamp"] == pytest.approx(0.1)
    assert user_payload["timeReference"].startswith("timestamps are relative seconds")


def test_external_llm_anonymises_websocket_paths_and_restores_local_output(config):
    captured = []
    path_tokens = []

    def handler(request):
        captured.append(json.loads(request.content))
        user_payload = json.loads(captured[-1]["messages"][1]["content"])
        values = [
            item["attributes"]["websocket.path"]
            for item in user_payload["evidence"]
            if "websocket.path" in item.get("attributes", {})
        ]
        if not values:
            raise AssertionError("websocket.path evidence missing from external payload")
        path_tokens.extend(values)
        return _llm_response(request, what_text=f"Rejected session used {values[0]}")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    service = _external_service(config, client, allow_external=True, anonymize_external=True)
    alert = load_inputs([FIXTURES / "d1" / "a4"], default_uc="UC5")[0]

    report = service.process_alert(alert)

    assert report["payload"]["mode"] == "llm"
    assert len(captured) == 1
    outbound_user_payload = captured[0]["messages"][1]["content"]
    assert "/ocpp/fake-cp-032" not in outbound_user_payload
    assert "fake-cp-032" not in outbound_user_payload
    assert path_tokens
    assert all(token.startswith("<path-") for token in path_tokens)
    restored_what = report["payload"]["elements"]["what"]
    assert "/ocpp/fake-cp-032" in restored_what
    assert path_tokens[0] not in restored_what
    client.close()


def test_external_llm_payload_anonymises_ocpp_and_contextual_identifiers(config):
    captured = []

    def handler(request):
        captured.append(json.loads(request.content))
        return _llm_response(request)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    external = replace(
        config.llm, base_url="https://llm.example.invalid/v1", allow_external=True, anonymize_external=True
    )
    generator = LLMGenerator(external, client=client)
    alert = Alert(
        alert_id="alert-1",
        kind=AlertKind.RULE_ALERT,
        timestamp=None,
        uc="UC5",
        priority="high",
        asset_id="cp-99",
    )
    item = EvidenceItem(
        evidence_id="ev-1",
        evidence_type="rule-trace",
        ref="ref-1",
        summary="TAG-xyz-1 opened transaction 12345678 on cp-99 with aa-bb-cc-dd-ee-ff",
        timestamp=1700000004.1,
        attributes={
            "OCPP_EXAMPLE.id_tag": "TAG-xyz-1",
            "transactionId": 12345678,
            "sessions": ["sess-1"],
            "assets": "cp-99",
            "transactions": {"42": {"count": 2}},
            "note": "peer aa-bb-cc-dd-ee-ff seen in cp-99_sessions",
        },
    )
    evidence = EvidenceBundle(items=(item,), related_alert_ids=())
    root = RootCause(event=None, confidence=None, method="test", label="heartbeat-flood", summary="synthetic")

    elements = generator.generate(alert, evidence, {}, root)

    assert len(captured) == 1
    outbound = captured[0]["messages"][1]["content"]
    for sensitive in ("TAG-xyz-1", "12345678", "sess-1", "cp-99", "aa-bb-cc-dd-ee-ff", "cp-99_sessions"):
        assert sensitive not in outbound
    user_payload = json.loads(outbound)
    attributes = user_payload["evidence"][0]["attributes"]
    assert attributes["OCPP_EXAMPLE.id_tag"].startswith("<user-")
    assert attributes["transactionId"].startswith("<session-")
    assert attributes["sessions"][0].startswith("<session-")
    assert attributes["assets"].startswith("<asset-")
    transaction_keys = list(attributes["transactions"])
    assert transaction_keys != ["42"]
    assert all(key.startswith("<session-") for key in transaction_keys)
    # the outbound tokens in the llm answer are restored to local identifiers
    assert elements["what"]
    client.close()
