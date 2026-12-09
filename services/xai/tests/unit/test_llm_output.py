from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from secanod_xai.bus import InMemoryBus
from secanod_xai.intake import load_inputs
from secanod_xai.llm import ExternalLLMRefused, LLMGenerator, LLMOutputError, _host_is_local_or_private
from secanod_xai.service import XaiService

FIXTURES = Path("tests/fixtures")


def _valid_content(first: str, playbook_ref: str | None, reason_if_none: str | None) -> dict:
    linked = {"text": "Evidence-backed explanation", "evidenceIds": [first]}
    return {
        "what": linked,
        "whyItMatters": linked,
        "signals": [
            {"name": "rule trace", "text": "The rule trace is the key signal", "evidenceIds": [first]}
        ],
        "relatedAlerts": {"items": [], "evidenceIds": [first]},
        "nextStep": {
            "text": "Inspect the evidence",
            "evidenceIds": [first],
            "playbookRef": playbook_ref,
            "reasonIfNone": reason_if_none,
        },
        "rootCause": {"label": "heartbeat-flood", "summary": "LLM root cause", "evidenceIds": [first]},
    }


def _transport(mutate: Callable[[dict, str], object]) -> httpx.Client:
    """A mock LLM whose message content is `mutate(valid_content, first_evidence_id)`."""

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        user_data = json.loads(payload["messages"][1]["content"])
        first = user_data["evidence"][0]["id"]
        template_next = user_data["templateDraft"].get("nextStep", {})
        valid = _valid_content(first, template_next.get("playbookRef"), template_next.get("reasonIfNone"))
        content = mutate(valid, first)
        text = content if isinstance(content, str) else json.dumps(content)
        return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})

    return httpx.Client(transport=httpx.MockTransport(handler))


def _service(config, client: httpx.Client, **llm_changes) -> XaiService:
    llm = replace(config.llm, base_url="http://127.0.0.1:8801/v1", **llm_changes)
    cfg = replace(config, mode="llm", llm=llm)
    service = XaiService(cfg, publisher=InMemoryBus())
    service.llm_generator = LLMGenerator(cfg.llm, client=client)
    return service


def _alert():
    return load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]


def _with(key: str, value: object) -> Callable[[dict, str], dict]:
    def mutate(content: dict, first: str) -> dict:
        content[key] = value
        return content

    return mutate


def test_llm_mode_text_has_no_duplicated_citation_tokens(config):
    # Regression for G12-09: models sometimes append their own citation token
    # ("... text [ev-1]"); the mechanically appended citation must appear once.
    def mutate(content: dict, first: str) -> dict:
        content["what"] = {"text": f"Model text with its own citation [{first}]", "evidenceIds": [first]}
        content["whyItMatters"] = {"text": f"Risk statement [{first}] [{first}]", "evidenceIds": [first]}
        content["signals"] = [{"name": "rule trace", "text": f"Key signal [{first}]", "evidenceIds": [first]}]
        content["nextStep"]["text"] = f"Inspect the evidence [{first}]"
        content["rootCause"]["summary"] = f"LLM root cause [{first}]"
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "llm"
    first = payload["evidence"][0]["id"]
    texts = [
        payload["elements"]["what"],
        payload["elements"]["whyItMatters"],
        payload["elements"]["nextStep"]["text"],
        payload["rootCause"]["summary"],
        *(signal["summary"] for signal in payload["elements"]["signals"]),
    ]
    for text in texts:
        assert text.endswith(f"[{first}]")
        assert f"[{first}] [{first}]" not in text
        # Each appended citation token appears exactly once at the end.
        assert text.count(f"[{first}]") == 1


def test_strip_model_citations_keeps_plain_text_unchanged():
    from secanod_xai.llm import _strip_model_citations

    assert _strip_model_citations("plain sentence.") == "plain sentence."
    assert _strip_model_citations("text [ev-1]") == "text"
    assert _strip_model_citations("text [ev-1], [ev-2]") == "text"


@pytest.mark.parametrize("text", ["[ev-1]", "[ev-1].", "([ev-1]).", "[ev-1] [ev-2]"])
def test_strip_model_citations_rejects_citation_only_text(text):
    from secanod_xai.llm import _strip_model_citations

    # Text without prose beyond citations is no explanation; rejecting it
    # routes the output to the coherent template fallback.
    with pytest.raises(LLMOutputError, match="no prose beyond evidence citations"):
        _strip_model_citations(text)


@pytest.mark.parametrize(
    "text",
    [
        "text [ev-1; ev-2]",
        "text [ev-1, ev-2,]",
        "the rate rose per ev-1",
        "ev-1",
        "the rate rose per ev-12.",
    ],
)
def test_strip_model_citations_rejects_malformed_and_unbracketed_references(text):
    from secanod_xai.llm import _strip_model_citations

    # Evidence references that are not cleanly strippable trailing citations —
    # malformed brackets or bare ids — must not survive into the report.
    with pytest.raises(LLMOutputError, match="inline evidence citations"):
        _strip_model_citations(text)


def test_strip_model_citations_tolerates_similar_non_reference_tokens():
    from secanod_xai.llm import _strip_model_citations

    # Tokens that merely contain an ev-<number> substring inside a word are not
    # evidence references and pass through untouched.
    assert _strip_model_citations("revision rev-1 was applied") == "revision rev-1 was applied"
    assert _strip_model_citations("Evidence-backed explanation") == "Evidence-backed explanation"


def test_llm_mode_citation_only_text_falls_back_to_template(config):
    def mutate(content: dict, first: str) -> dict:
        content["what"] = {"text": f"[{first}]", "evidenceIds": [first]}
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert "no prose beyond evidence citations" in payload["fallbackReason"]


def test_llm_mode_malformed_citation_bracket_falls_back_to_template(config):
    def mutate(content: dict, first: str) -> dict:
        content["what"] = {"text": f"The rate increased [{first}; {first}]", "evidenceIds": [first]}
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert "inline evidence citations" in payload["fallbackReason"]


def test_strip_model_citations_handles_terminal_punctuation():
    from secanod_xai.llm import _strip_model_citations

    # Citations followed by terminal punctuation are stripped; the punctuation
    # is kept on the remaining text so the sentence stays terminated.
    assert _strip_model_citations("text [ev-1].") == "text."
    assert _strip_model_citations("text [ev-1]!") == "text!"
    # Multi-token trailing forms, both separate brackets and comma-joined ids.
    assert _strip_model_citations("text [ev-1] [ev-2].") == "text."
    assert _strip_model_citations("text [ev-1, ev-2].") == "text."
    assert _strip_model_citations("text [ev-1], [ev-2].") == "text."
    # Punctuation already ending the remaining text is not doubled.
    assert _strip_model_citations("text. [ev-1].") == "text."


def test_strip_model_citations_preserves_non_citation_bracketed_prose():
    from secanod_xai.llm import _strip_model_citations

    # Bracketed prose that is not an evidence citation is meaningful text.
    assert (
        _strip_model_citations("Use the OCPP payload [BootNotification]")
        == "Use the OCPP payload [BootNotification]"
    )
    # It is also preserved when a true evidence citation token follows it.
    assert (
        _strip_model_citations("Use the OCPP payload [BootNotification] [ev-1]")
        == "Use the OCPP payload [BootNotification]"
    )
    assert (
        _strip_model_citations("Use the OCPP payload [BootNotification] [ev-1].")
        == "Use the OCPP payload [BootNotification]."
    )


def test_llm_mode_punctuated_model_citations_are_not_duplicated(config):
    # Regression for G12-09 review: citations followed by terminal punctuation
    # ("... [ev-1].") must be stripped before the mechanical citation is appended.
    def mutate(content: dict, first: str) -> dict:
        content["what"] = {"text": f"The rate increased [{first}].", "evidenceIds": [first]}
        content["whyItMatters"] = {
            "text": f"Risk statement [{first}] [{first}].",
            "evidenceIds": [first],
        }
        content["signals"] = [
            {"name": "rule trace", "text": f"Key signal [{first}], [{first}].", "evidenceIds": [first]}
        ]
        content["nextStep"]["text"] = f"Inspect the evidence [{first}]."
        content["rootCause"]["summary"] = f"LLM root cause [{first}]."
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "llm"
    first = payload["evidence"][0]["id"]
    texts = [
        payload["elements"]["what"],
        payload["elements"]["whyItMatters"],
        payload["elements"]["nextStep"]["text"],
        payload["rootCause"]["summary"],
        *(signal["summary"] for signal in payload["elements"]["signals"]),
    ]
    for text in texts:
        assert text.endswith(f"[{first}]")
        # The mechanically appended citation token appears exactly once.
        assert text.count(f"[{first}]") == 1


def test_llm_mode_non_citation_bracketed_prose_is_preserved(config):
    def mutate(content: dict, first: str) -> dict:
        content["what"] = {
            "text": f"Use the OCPP payload [BootNotification] [{first}]",
            "evidenceIds": [first],
        }
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "llm"
    what = payload["elements"]["what"]
    assert "[BootNotification]" in what
    first = payload["evidence"][0]["id"]
    assert what.count(f"[{first}]") == 1


def test_strip_model_citations_preserves_unrelated_whitespace_exactly():
    from secanod_xai.llm import _strip_model_citations

    # Byte-precise stripping: unrelated characters of the model text, including
    # whitespace runs inside quoted evidence fragments, are never normalised.
    assert _strip_model_citations("Use 'foo  bar' [ev-1]") == "Use 'foo  bar'"
    assert _strip_model_citations("Use 'foo  bar' [ev-1].") == "Use 'foo  bar'."
    assert _strip_model_citations("plain  spaced sentence.") == "plain  spaced sentence."
    assert _strip_model_citations("a  b [ev-1]") == "a  b"


def test_strip_model_citations_strips_trailing_citation_parentheticals():
    from secanod_xai.llm import _strip_model_citations

    # A trailing parenthetical holding only citations is removed with its
    # parentheses; the sentence punctuation is kept on the remaining text.
    assert _strip_model_citations("Evidence supports this ([ev-1]).") == "Evidence supports this."
    assert _strip_model_citations("Evidence supports this ([ev-1])") == "Evidence supports this"
    assert _strip_model_citations("text ([ev-1, ev-2]).") == "text."
    assert "()" not in _strip_model_citations("Evidence supports this ([ev-1]).")
    # Parentheticals mixing prose with citations are not cleanly strippable.
    with pytest.raises(LLMOutputError, match="inline evidence citations"):
        _strip_model_citations("text (see [ev-1]).")


@pytest.mark.parametrize(
    "text",
    [
        "The [ev-1] rule fired",
        "According to [ev-1], the rate increased",
        "[ev-1] The rule fired",
        "This fact ([ev-1]) matters",
        "The rate rose [ev-1]. Then it fell.",
        "The [ev-1, ev-2] rule fired",
    ],
)
def test_strip_model_citations_rejects_inline_citations(text):
    from secanod_xai.llm import _strip_model_citations

    # Citations embedded in the prose cannot be removed without corrupting it;
    # the output is rejected so the service uses the coherent template fallback.
    with pytest.raises(LLMOutputError, match="inline evidence citations"):
        _strip_model_citations(text)


def test_strip_model_citations_neither_strips_nor_rejects_non_citation_prose():
    from secanod_xai.llm import _strip_model_citations

    assert (
        _strip_model_citations("The [BootNotification] payload fired")
        == "The [BootNotification] payload fired"
    )
    assert (
        _strip_model_citations("The [BootNotification] payload fired [ev-1]")
        == "The [BootNotification] payload fired"
    )


def test_llm_mode_inline_model_citations_fall_back_to_template(config):
    # Regression for G12-09 review: exact evidence-id citations embedded in the
    # prose cannot be cleanly stripped, so the service falls back coherently.
    def mutate(content: dict, first: str) -> dict:
        content["what"] = {"text": f"The [{first}] rule fired", "evidenceIds": [first]}
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert "inline evidence citations" in payload["fallbackReason"]


def test_llm_mode_connective_model_citations_fall_back_to_template(config):
    def mutate(content: dict, first: str) -> dict:
        content["whyItMatters"] = {
            "text": f"According to [{first}], the rate increased",
            "evidenceIds": [first],
        }
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert "inline evidence citations" in payload["fallbackReason"]


def test_llm_mode_trailing_citation_parenthetical_is_cleanly_stripped(config):
    def mutate(content: dict, first: str) -> dict:
        content["what"] = {"text": f"Evidence supports this ([{first}]).", "evidenceIds": [first]}
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "llm"
    first = payload["evidence"][0]["id"]
    what = payload["elements"]["what"]
    assert what == f"Evidence supports this. [{first}]"
    assert "()" not in what
    assert what.count(f"[{first}]") == 1


def test_llm_prompt_requests_uncited_prose(config):
    # The intended design: textual fields are uncited prose and evidence linkage
    # is supplied only through the evidenceIds arrays.
    systems = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        systems.append(payload["messages"][0]["content"])
        user_data = json.loads(payload["messages"][1]["content"])
        first = user_data["evidence"][0]["id"]
        template_next = user_data["templateDraft"].get("nextStep", {})
        valid = _valid_content(first, template_next.get("playbookRef"), template_next.get("reasonIfNone"))
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(valid)}}]})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    _service(config, client).process_alert(_alert())
    assert len(systems) == 1
    assert "plain prose" in systems[0]
    assert "evidenceIds" in systems[0]


def test_fenced_json_answer_is_accepted(config):
    client = _transport(lambda content, first: "```json\n" + json.dumps(content) + "\n```")
    payload = _service(config, client).process_alert(_alert())["payload"]
    assert payload["mode"] == "llm"
    assert payload["rootCause"]["summary"].startswith("LLM root cause")


def test_llm_root_cause_and_model_are_reported(config):
    payload = _service(config, _transport(lambda c, f: c)).process_alert(_alert())["payload"]
    assert payload["model"] == {"name": config.llm.model, "version": "on-prem-endpoint"}
    assert "fallbackReason" not in payload


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda c, f: "this is not json", "not valid JSON"),
        (lambda c, f: "[1, 2]", "is not an object"),
        (lambda c, f: {k: v for k, v in c.items() if k != "nextStep"}, "misses nextStep"),
        (_with("signals", "a string"), "signals must be a list"),
        (_with("signals", [{"text": "no name"}]), "signals[0] is invalid"),
        (
            lambda c, f: _with("signals", [{"name": "s", "evidenceIds": ["ev-999"]}])(c, f),
            "signals[0] has missing",
        ),
        (_with("relatedAlerts", {"items": "x"}), "relatedAlerts.items must be a list"),
        (_with("relatedAlerts", {"items": ["a"], "evidenceIds": []}), "relatedAlerts has missing"),
        (_with("what", {"text": "  ", "evidenceIds": []}), "what.text is missing"),
        (
            lambda c, f: _with("whyItMatters", {"text": "x", "evidenceIds": [f, "ev-999"]})(c, f),
            "whyItMatters has",
        ),
    ],
)
def test_invalid_llm_output_falls_back_to_template(config, mutate, reason):
    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert reason in payload["fallbackReason"]


def test_missing_choices_falls_back_to_template(config):
    client = httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"id": "x"}))
    )
    payload = _service(config, client).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert "choices[0].message.content" in payload["fallbackReason"]


def test_http_error_falls_back_to_template(config):
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(503)))
    payload = _service(config, client).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert payload["fallbackReason"].startswith("template fallback after LLM failure:")


def test_non_json_http_body_falls_back_to_template(config):
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, text="<html>")))
    assert _service(config, client).process_alert(_alert())["payload"]["mode"] == "template"


def test_empty_signal_list_uses_first_evidence_item(config):
    report = _service(config, _transport(_with("signals", []))).process_alert(_alert())
    signals = report["payload"]["elements"]["signals"]
    assert len(signals) == 1
    assert signals[0]["evidenceId"] == report["payload"]["evidence"][0]["id"]


def test_signal_without_text_uses_its_name(config):
    def mutate(content, first):
        content["signals"] = [{"name": "named signal", "evidenceIds": [first]}]
        return content

    signals = _service(config, _transport(mutate)).process_alert(_alert())["payload"]["elements"]["signals"]
    assert signals[0]["summary"].startswith("named signal [")


def test_llm_mode_respects_disabled_elements(config):
    service = _service(config, _transport(lambda c, f: c))
    service.policy.default = {"relatedAlerts": False}
    elements = service.process_alert(_alert())["payload"]["elements"]
    assert "relatedAlerts" not in elements
    assert {"what", "whyItMatters", "signals", "nextStep"} <= set(elements)


def test_non_object_root_cause_falls_back_to_template(config):
    payload = _service(config, _transport(_with("rootCause", "a string"))).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert "rootCause must be an object" in payload["fallbackReason"]


@pytest.mark.parametrize("root_cause", [None, [], 7])
def test_non_object_root_cause_variants_fall_back_to_template(config, root_cause):
    payload = _service(config, _transport(_with("rootCause", root_cause))).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert "rootCause must be an object" in payload["fallbackReason"]


def test_wrong_type_playbook_ref_falls_back_to_template(config):
    def mutate(content, first):
        content["nextStep"]["playbookRef"] = 7
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert "nextStep.playbookRef must be a string or null" in payload["fallbackReason"]


@pytest.mark.parametrize("bad_ref", [[], {}, True])
def test_non_string_playbook_ref_falls_back_to_template(config, bad_ref):
    def mutate(content, first):
        content["nextStep"]["playbookRef"] = bad_ref
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert "nextStep.playbookRef must be a string or null" in payload["fallbackReason"]


def test_wrong_type_reason_if_none_falls_back_to_template(config):
    def mutate(content, first):
        content["nextStep"]["reasonIfNone"] = 7
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert "nextStep.reasonIfNone must be a string or null" in payload["fallbackReason"]


def test_non_template_playbook_ref_falls_back_to_template(config):
    def mutate(content, first):
        content["nextStep"]["playbookRef"] = "pb-1"
        return content

    payload = _service(config, _transport(mutate)).process_alert(_alert())["payload"]
    assert payload["mode"] == "template"
    assert "must match the template draft" in payload["fallbackReason"]


@pytest.mark.parametrize(
    ("host", "allowed"),
    [
        ("localhost", True),
        ("127.0.0.1", True),
        ("10.1.2.3", True),
        ("192.168.0.4", True),
        ("169.254.1.1", True),
        ("::1", True),
        ("100.64.1.2", False),
        ("8.8.8.8", False),
        ("llm.example.com", False),
        ("", False),
    ],
)
def test_host_classification(host, allowed):
    assert _host_is_local_or_private(host) is allowed


@pytest.mark.parametrize(
    ("host", "allowed"),
    [
        ("100.64.0.1", True),
        ("100.64.1.2", True),
        ("100.127.255.254", True),
        ("100.128.0.1", False),
        ("8.8.8.8", False),
    ],
)
def test_configured_cidr_hosts_are_classified_onprem(host, allowed):
    assert _host_is_local_or_private(host, ("100.64.0.0/10",)) is allowed


@pytest.mark.parametrize(
    ("host", "allowed"),
    [
        ("llm-overlay.internal", True),
        ("LLM-Overlay.Internal.", True),
        ("other.llm-overlay.internal", False),
        ("llm-overlay.internal.evil.example", False),
    ],
)
def test_configured_hostnames_match_exactly(host, allowed):
    assert _host_is_local_or_private(host, ("llm-overlay.internal",)) is allowed


def test_endpoint_inside_configured_range_is_allowed_without_external_opt_in(config):
    generator = LLMGenerator(
        replace(
            config.llm,
            base_url="http://100.64.1.2:8000/v1",
            allowed_onprem_endpoints=("100.64.0.0/10",),
        )
    )
    generator._check_endpoint_allowed()


def test_endpoint_outside_configured_range_is_refused_without_external_opt_in(config):
    generator = LLMGenerator(
        replace(
            config.llm,
            base_url="http://100.128.0.1:8000/v1",
            allowed_onprem_endpoints=("100.64.0.0/10",),
        )
    )
    with pytest.raises(ExternalLLMRefused, match="100.128.0.1"):
        generator._check_endpoint_allowed()


def test_configured_onprem_hostname_is_allowed_without_external_opt_in(config):
    generator = LLMGenerator(
        replace(
            config.llm,
            base_url="http://llm-overlay.internal/v1",
            allowed_onprem_endpoints=("llm-overlay.internal",),
        )
    )
    generator._check_endpoint_allowed()


def test_external_hostname_is_refused_without_opt_in(config):
    generator = LLMGenerator(replace(config.llm, base_url="https://llm.example.com/v1"))
    with pytest.raises(ExternalLLMRefused, match="llm.example.com"):
        generator._check_endpoint_allowed()


def test_external_endpoint_is_refused_with_opt_in_but_without_anonymisation(config):
    generator = LLMGenerator(replace(config.llm, base_url="https://llm.example.com/v1", allow_external=True))
    with pytest.raises(ExternalLLMRefused, match="XAI_LLM_ANONYMIZE_EXTERNAL"):
        generator._check_endpoint_allowed()


def test_external_endpoint_is_allowed_with_opt_in_and_anonymisation(config):
    generator = LLMGenerator(
        replace(
            config.llm,
            base_url="https://llm.example.com/v1",
            allow_external=True,
            anonymize_external=True,
        )
    )
    generator._check_endpoint_allowed()


def test_generator_without_client_opens_and_closes_its_own(config, monkeypatch):
    closed = []

    class RecordingClient(httpx.Client):
        def close(self):
            closed.append(True)
            super().close()

    def factory(timeout):
        return RecordingClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(500)), timeout=timeout
        )

    monkeypatch.setattr(httpx, "Client", factory)
    generator = LLMGenerator(replace(config.llm, base_url="http://127.0.0.1:8801/v1"))
    with pytest.raises(httpx.HTTPStatusError):
        generator.generate(_alert(), _evidence(config), {}, _root_cause())
    assert closed == [True]


def _evidence(config):
    from secanod_xai.evidence import EvidenceBuilder, InMemoryAlertIndex, RuleCatalogue

    alert = _alert()
    return EvidenceBuilder(RuleCatalogue(config.rule_catalogue_path), 300).build(
        alert, InMemoryAlertIndex([alert])
    )


def _root_cause():
    from secanod_xai.models import RootCause

    return RootCause(event="ev-1", confidence=None, method="temporal", label="x", summary="y [ev-1]")


def test_parse_content_rejects_bad_text_directly():
    with pytest.raises(LLMOutputError):
        LLMGenerator._parse_content("```\nnot json\n```")
