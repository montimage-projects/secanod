from __future__ import annotations

import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from .anonymize import ExternalPayloadAnonymizer
from .config import LLMConfig, host_matches_allowed_onprem
from .models import Alert, EvidenceBundle, RootCause


class LLMOutputError(ValueError):
    pass


class ExternalLLMRefused(PermissionError):
    pass


LLM_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["what", "whyItMatters", "signals", "relatedAlerts", "nextStep", "rootCause"],
    "properties": {
        "what": {"$ref": "#/definitions/linkedText"},
        "whyItMatters": {"$ref": "#/definitions/linkedText"},
        "signals": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["name", "text", "evidenceIds"],
                "properties": {
                    "name": {"type": "string"},
                    "text": {"type": "string"},
                    "evidenceIds": {"type": "array", "items": {"type": "string"}},
                },
                "additionalProperties": False,
            },
        },
        "relatedAlerts": {
            "type": "object",
            "required": ["items", "evidenceIds"],
            "properties": {
                "items": {"type": "array", "items": {"type": "string"}},
                "evidenceIds": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        "nextStep": {
            "type": "object",
            "required": ["text", "evidenceIds", "playbookRef", "reasonIfNone"],
            "properties": {
                "text": {"type": "string"},
                "evidenceIds": {"type": "array", "items": {"type": "string"}},
                "playbookRef": {"type": ["string", "null"]},
                "reasonIfNone": {"type": ["string", "null"]},
            },
            "additionalProperties": False,
        },
        "rootCause": {
            "type": "object",
            "required": ["label", "summary", "evidenceIds"],
            "properties": {
                "label": {"type": "string"},
                "summary": {"type": "string"},
                "evidenceIds": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
    },
    "definitions": {
        "linkedText": {
            "type": "object",
            "required": ["text", "evidenceIds"],
            "properties": {
                "text": {"type": "string"},
                "evidenceIds": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        }
    },
    "additionalProperties": False,
}


def _host_is_local_or_private(host: str, allowed_onprem_endpoints: tuple[str, ...] = ()) -> bool:
    if host.lower() in {"localhost", "localhost.localdomain"}:
        return True
    if host_matches_allowed_onprem(host, allowed_onprem_endpoints):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_private or address.is_link_local


def _refs(ids: list[str]) -> str:
    return "[" + ", ".join(dict.fromkeys(ids)) + "]"


# Evidence ids are generated as ``ev-<number>``; a citation bracket holds one
# or more comma-separated evidence ids and nothing else. Matching that shape is
# how the stripper tells model citations apart from unrelated bracketed prose
# such as ``[BootNotification]``. Consecutive citation brackets separated only
# by whitespace or commas form one citation cluster.
_CITATION_BRACKET = r"\[\s*ev-\d+(?:\s*,\s*ev-\d+)*\s*\]"
_CITATION_CLUSTER = rf"{_CITATION_BRACKET}(?:[\s,]+{_CITATION_BRACKET})*"
_EVIDENCE_REFERENCE = re.compile(r"(?<![\w-])ev-\d+(?!\w)")
_TRAILING_CLUSTER = re.compile(rf"\s*{_CITATION_CLUSTER}(?P<punct>[,.!?;:]*)$")
_TRAILING_CITATION_PARENTHETICAL = re.compile(rf"\s*\(\s*{_CITATION_CLUSTER}\s*\)(?P<punct>[,.!?;:]*)$")
_TERMINAL_PUNCTUATION = (",", ".", "!", "?", ";", ":")


def _strip_model_citations(text: str) -> str:
    """Remove model citations that can be stripped cleanly; reject the rest.

    The component appends one normalised citation list itself, so any citation
    the model leaves in its text would duplicate it. Only trailing forms are
    cleanly removable: a trailing citation cluster (``text [ev-1].``) and a
    trailing citation-only parenthetical (``text ([ev-1]).``). Those are
    removed byte-precisely — terminal punctuation is kept on the preceding
    text unless it is already punctuated, and no other character of the model
    text is touched. Any other evidence reference in the prose — a citation
    bracket embedded in a sentence (``The [ev-1] rule fired``), a malformed
    bracket (``[ev-1; ev-2]``) or a bare evidence id (``per ev-1``) — cannot be
    removed without corrupting or contradicting the text, so it is rejected
    with ``LLMOutputError`` and the service falls back to the coherent template
    output. Text that contains no prose beyond citations is rejected as well.
    Bracketed prose holding no evidence id is neither stripped nor rejected.
    """
    stripped = text.strip()
    while True:
        match = _TRAILING_CITATION_PARENTHETICAL.search(stripped) or _TRAILING_CLUSTER.search(stripped)
        if match is None:
            break
        before = stripped[: match.start()]
        punct = match.group("punct")
        if punct and before and not before.endswith(_TERMINAL_PUNCTUATION):
            before += punct
        stripped = before
    if not stripped:
        raise LLMOutputError("model text contains no prose beyond evidence citations")
    if _EVIDENCE_REFERENCE.search(stripped):
        raise LLMOutputError("model text contains inline evidence citations")
    return stripped


class LLMGenerator:
    def __init__(self, config: LLMConfig, client: httpx.Client | None = None):
        self.config = config
        self.client = client

    def _endpoint_is_external(self) -> bool:
        host = urlparse(self.config.base_url).hostname or ""
        return not _host_is_local_or_private(host, self.config.allowed_onprem_endpoints)

    def _check_endpoint_allowed(self) -> None:
        host = urlparse(self.config.base_url).hostname or ""
        if not self._endpoint_is_external():
            return
        if not self.config.allow_external:
            raise ExternalLLMRefused(
                f"LLM endpoint host {host!r} is not loopback/private or an approved on-prem endpoint; configure XAI_LLM_ALLOWED_ONPREM_ENDPOINTS for approved on-prem ranges or set XAI_ALLOW_EXTERNAL_LLM=true and XAI_LLM_ANONYMIZE_EXTERNAL=true only for approved anonymised traffic"
            )
        if not self.config.anonymize_external:
            raise ExternalLLMRefused(
                f"LLM endpoint host {host!r} is external; set XAI_LLM_ANONYMIZE_EXTERNAL=true before sending anonymised traffic"
            )

    def generate(
        self,
        alert: Alert,
        evidence: EvidenceBundle,
        template_elements: dict[str, object],
        root_cause: RootCause,
    ) -> dict[str, object]:
        self._check_endpoint_allowed()
        anonymizer = None
        if self._endpoint_is_external():
            anonymizer = ExternalPayloadAnonymizer.for_alert_evidence(alert, evidence)
        payload = self._request_payload(alert, evidence, template_elements, root_cause, anonymizer=anonymizer)
        close_client = self.client is None
        client = self.client or httpx.Client(timeout=self.config.timeout_seconds)
        try:
            response = client.post(f"{self.config.base_url}/chat/completions", json=payload)
            response.raise_for_status()
            body = response.json()
        finally:
            if close_client:
                client.close()
        try:
            content = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMOutputError("LLM response does not contain choices[0].message.content") from exc
        parsed = self._parse_content(content)
        if anonymizer is not None:
            parsed = anonymizer.restore(parsed)
        expected_next_step = template_elements.get("nextStep")
        if not isinstance(expected_next_step, dict):
            expected_next_step = None
        return self._to_elements(parsed, evidence, expected_next_step)

    def _request_payload(
        self,
        alert: Alert,
        evidence: EvidenceBundle,
        template_elements: dict[str, object],
        root_cause: RootCause,
        anonymizer: ExternalPayloadAnonymizer | None = None,
    ) -> dict[str, Any]:
        evidence_rows = [item.as_dict() for item in evidence.items]
        system = (
            "You are the secAnoD XAI explanation writer. Use only the supplied evidence. "
            "Do not invent facts, attack names, IP addresses, playbook ids, or numbers. "
            "Copy nextStep.playbookRef and nextStep.reasonIfNone exactly from templateDraft.nextStep. "
            "Return only JSON matching the schema. Write textual fields as plain prose without citations "
            "or bracketed evidence references; supply evidence linkage only in the evidenceIds arrays. "
            "Every non-empty textual claim must list at least one evidence id in its evidenceIds array, "
            "never in the prose itself."
        )
        user_data: dict[str, Any] = {
            "alert": {
                "id": alert.alert_id,
                "kind": alert.kind.value,
                "priority": alert.priority,
                "ruleId": alert.rule_id,
                "ruleDescription": alert.rule_description,
                "label": alert.label,
                "uc": alert.uc,
            },
            "templateDraft": template_elements,
            "rootCauseDraft": root_cause.as_dict(),
            "evidence": evidence_rows,
            "relatedAlertIds": list(evidence.related_alert_ids),
        }
        if anonymizer is not None:
            if anonymizer.time_base is not None:
                user_data["timeReference"] = (
                    "timestamps are relative seconds from the earliest evidence timestamp"
                )
            user_data = anonymizer.anonymize(user_data)
        user = json.dumps(user_data, ensure_ascii=False)
        return {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "evidence_linked_xai_explanation",
                    "strict": True,
                    "schema": LLM_OUTPUT_SCHEMA,
                },
            },
        }

    @staticmethod
    def _parse_content(content: str) -> dict[str, Any]:
        text = content.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            text = "\n".join(lines).strip()
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LLMOutputError("LLM output is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise LLMOutputError("LLM output JSON is not an object")
        return parsed

    @staticmethod
    def _linked_text(block: Any, valid_ids: set[str], field: str) -> str:
        if not isinstance(block, dict) or not isinstance(block.get("text"), str) or not block["text"].strip():
            raise LLMOutputError(f"{field}.text is missing")
        ids = block.get("evidenceIds")
        if (
            not isinstance(ids, list)
            or not ids
            or any(not isinstance(item, str) or item not in valid_ids for item in ids)
        ):
            raise LLMOutputError(f"{field} has missing or unknown evidence ids")
        return f"{_strip_model_citations(block['text'])} {_refs(ids)}"

    def _to_elements(
        self,
        parsed: dict[str, Any],
        evidence: EvidenceBundle,
        expected_next_step: dict[str, object] | None = None,
    ) -> dict[str, object]:
        valid_ids = {item.evidence_id for item in evidence.items}
        for key in ("what", "whyItMatters", "signals", "relatedAlerts", "nextStep", "rootCause"):
            if key not in parsed:
                raise LLMOutputError(f"LLM output misses {key}")

        signals_in = parsed["signals"]
        if not isinstance(signals_in, list):
            raise LLMOutputError("signals must be a list")
        signals: list[dict[str, Any]] = []
        for index, signal in enumerate(signals_in):
            if not isinstance(signal, dict) or not signal.get("name"):
                raise LLMOutputError(f"signals[{index}] is invalid")
            ids = signal.get("evidenceIds")
            if not isinstance(ids, list) or not ids or any(item not in valid_ids for item in ids):
                raise LLMOutputError(f"signals[{index}] has missing or unknown evidence ids")
            raw_text = signal.get("text")
            text = raw_text if isinstance(raw_text, str) else str(signal["name"])
            signals.append(
                {
                    "name": str(signal["name"]),
                    "evidenceId": ids[0],
                    "summary": f"{_strip_model_citations(text)} {_refs(ids)}",
                }
            )
        if not signals:
            first = evidence.items[0]
            signals.append(
                {"name": first.evidence_type, "evidenceId": first.evidence_id, "summary": first.summary}
            )

        related = parsed["relatedAlerts"]
        if not isinstance(related, dict) or not isinstance(related.get("items"), list):
            raise LLMOutputError("relatedAlerts.items must be a list")
        related_ids = related.get("evidenceIds")
        if related["items"] and (
            not isinstance(related_ids, list)
            or not related_ids
            or any(item not in valid_ids for item in related_ids)
        ):
            raise LLMOutputError("relatedAlerts has missing or unknown evidence ids")

        next_step = parsed["nextStep"]
        next_text = self._linked_text(next_step, valid_ids, "nextStep")
        playbook_ref = next_step.get("playbookRef")
        if playbook_ref is not None and not isinstance(playbook_ref, str):
            raise LLMOutputError("nextStep.playbookRef must be a string or null")
        reason_if_none = next_step.get("reasonIfNone")
        if reason_if_none is not None and not isinstance(reason_if_none, str):
            raise LLMOutputError("nextStep.reasonIfNone must be a string or null")
        if expected_next_step is not None and (
            playbook_ref != expected_next_step.get("playbookRef")
            or reason_if_none != expected_next_step.get("reasonIfNone")
        ):
            raise LLMOutputError("nextStep playbook reference fields must match the template draft")
        root = parsed["rootCause"]
        if not isinstance(root, dict):
            raise LLMOutputError("rootCause must be an object")
        root_summary = self._linked_text(
            {"text": root.get("summary"), "evidenceIds": root.get("evidenceIds")}, valid_ids, "rootCause"
        )

        return {
            "what": self._linked_text(parsed["what"], valid_ids, "what"),
            "whyItMatters": self._linked_text(parsed["whyItMatters"], valid_ids, "whyItMatters"),
            "signals": signals,
            "relatedAlerts": [str(item) for item in related["items"]],
            "nextStep": {
                "text": next_text,
                "playbookRef": playbook_ref,
                "reasonIfNone": reason_if_none,
            },
            "_llmRootCauseSummary": root_summary,
        }
