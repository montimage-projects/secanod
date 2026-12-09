import json
from types import SimpleNamespace

import httpx
import pytest

from secanod_llm_engine.config import ConfigurationError, EngineConfig
from secanod_llm_engine.detection import llm
from secanod_llm_engine.detection.llm import (
    LLMError,
    MockReasoningClient,
    OpenAICompatibleReasoningClient,
    parse_assessment,
)


def test_parse_assessment_json_object():
    assessment = parse_assessment('prefix {"label":"x","mitre":["T1498"],"confidence":0.7} suffix')
    assert assessment.label == "x"
    assert assessment.mitre == ["T1498"]


def test_parse_assessment_rejects_non_json():
    with pytest.raises(LLMError):
        parse_assessment("not json")


@pytest.mark.parametrize(
    "content",
    [
        "{label: x}",
        '{"label": "x", "confidence": 2}',
        '{"label": "", "confidence": 0.5}',
    ],
)
def test_parse_assessment_rejects_invalid_or_out_of_range_json(content):
    with pytest.raises(LLMError, match="invalid"):
        parse_assessment(content)


@pytest.mark.parametrize(
    ("features", "label", "mitre"),
    [
        (
            {"flow_total_ocpp16_heartbeat_packets": 5},
            "cyberattack_ocpp16_dos_flooding_heartbeat",
            "T1498",
        ),
        (
            {"flow_total_ocpp16_setchargingprofile_packets": 3},
            "cyberattack_ocpp16_fdi_chargingprofile",
            "T1565",
        ),
        (
            {"flow_total_ocpp16_authorize_not_accepted_packets": 2},
            "cyberattack_ocpp16_doc_idtag",
            "T1078",
        ),
        ({}, "unknown", "T1046"),
    ],
)
def test_mock_reasoning_labels_by_dominant_ocpp_feature(features, label, mitre):
    window = {"feature_summary": features, "indicators": [{"score": 0.4}, {"score": 0.9}]}
    assessment, latency = MockReasoningClient().assess(window)
    assert assessment.label == label
    assert assessment.mitre == [mitre]
    assert assessment.confidence == 0.9
    assert latency >= 0


def test_mock_reasoning_confidence_defaults_to_zero_without_indicators():
    assessment, _ = MockReasoningClient().assess({})
    assert assessment.confidence == 0.0


def install_transport(monkeypatch, handler):
    """Route the client's httpx.Client through an in-memory MockTransport."""
    real_client = httpx.Client

    def client_factory(**kwargs):
        return real_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(
        llm, "httpx", SimpleNamespace(Client=client_factory, HTTPError=httpx.HTTPError)
    )


def chat_response(content):
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


def client(**kwargs):
    return OpenAICompatibleReasoningClient(
        EngineConfig(llm_base_url="http://127.0.0.1:8801/v1/", llm_model="m", **kwargs)
    )


def test_live_client_refuses_external_endpoint_at_construction():
    with pytest.raises(ConfigurationError):
        OpenAICompatibleReasoningClient(EngineConfig(llm_base_url="https://8.8.8.8/v1"))


def test_live_client_posts_chat_completion_and_parses_answer(monkeypatch):
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["body"] = json.loads(request.content)
        return chat_response('{"label": "flood", "mitre": ["T1498"], "confidence": 0.8}')

    install_transport(monkeypatch, handler)
    assessment, latency = client().assess({"uc": "UC5", "feature_summary": {}})
    assert seen["url"] == "http://127.0.0.1:8801/v1/chat/completions"
    assert seen["body"]["model"] == "m"
    assert seen["body"]["temperature"] == 0
    assert '"uc": "UC5"' in seen["body"]["messages"][1]["content"]
    assert assessment.label == "flood"
    assert latency >= 0


def test_live_client_prompt_constrains_label_to_taxonomy(monkeypatch):
    """#34: the prompt must enumerate the canonical taxonomy, not free text."""
    from secanod_llm_engine.labels import allowed_prompt_labels

    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return chat_response(
            '{"label": "cyberattack_ocpp16_dos_flooding_heartbeat", '
            '"mitre": ["T1498"], "confidence": 0.9}'
        )

    install_transport(monkeypatch, handler)
    client().assess({"uc": "UC5", "feature_summary": {}})
    prompt = seen["body"]["messages"][1]["content"]
    for label in allowed_prompt_labels():
        assert label in prompt
    assert "MUST be exactly one of these" in prompt


def test_live_client_prompt_includes_configured_custom_threat_class(monkeypatch):
    """Operator-configured classes are part of the effective prompt taxonomy."""
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return chat_response('{"label": "custom_attack", "mitre": ["T1498"], "confidence": 0.9}')

    install_transport(monkeypatch, handler)
    client(scope_threat_classes=("custom_attack",)).assess({"uc": "UC5", "feature_summary": {}})
    assert "custom_attack" in seen["body"]["messages"][1]["content"]


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500, json={"error": "boom"}),
        httpx.Response(200, json={"choices": []}),
        httpx.Response(200, json={"unexpected": True}),
        httpx.Response(200, json={"choices": [{"message": None}]}),
    ],
)
def test_live_client_wraps_http_and_shape_errors(monkeypatch, response):
    install_transport(monkeypatch, lambda request: response)
    with pytest.raises(LLMError, match="call failed"):
        client().assess({})


def test_live_client_wraps_connection_errors(monkeypatch):
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    install_transport(monkeypatch, handler)
    with pytest.raises(LLMError, match="call failed"):
        client().assess({})


def test_live_client_wraps_non_json_response_body(monkeypatch):
    for body in ("<html>proxy</html>", "", "not json"):
        install_transport(monkeypatch, lambda request, body=body: httpx.Response(200, text=body))
        with pytest.raises(LLMError):
            client().assess({})


def test_live_client_wraps_null_message_content(monkeypatch):
    for content in (None, [], {}, 0):
        install_transport(monkeypatch, lambda request, content=content: chat_response(content))
        with pytest.raises(LLMError, match="call failed"):
            client().assess({})
