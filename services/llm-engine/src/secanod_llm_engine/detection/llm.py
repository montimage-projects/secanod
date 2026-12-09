"""T2 reasoning through an OpenAI-compatible on-premises endpoint."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
from pydantic import ValidationError

from secanod_llm_engine.config import EngineConfig
from secanod_llm_engine.labels import UNKNOWN_LABEL, allowed_prompt_labels
from secanod_llm_engine.models import LLMAssessment


class LLMError(RuntimeError):
    """Raised when the T2 endpoint or its response is unusable."""


class ReasoningClient(Protocol):
    name: str
    version: str

    def assess(self, serialized_window: dict[str, Any]) -> tuple[LLMAssessment, float]:
        """Return an assessment and the measured call latency in milliseconds."""


@dataclass
class MockReasoningClient:
    """Deterministic test double for T2; it never performs network I/O."""

    name: str = "mock-llm"
    version: str = "poc-fixture"

    def assess(self, serialized_window: dict[str, Any]) -> tuple[LLMAssessment, float]:
        started = time.perf_counter()
        features = serialized_window.get("feature_summary", {})
        heartbeat = float(features.get("flow_total_ocpp16_heartbeat_packets", 0.0))
        charging = float(features.get("flow_total_ocpp16_setchargingprofile_packets", 0.0))
        denied = float(features.get("flow_total_ocpp16_authorize_not_accepted_packets", 0.0))
        if heartbeat >= charging and heartbeat >= denied and heartbeat > 0:
            label = "cyberattack_ocpp16_dos_flooding_heartbeat"
            mitre = ["T1498"]
        elif charging >= denied and charging > 0:
            label = "cyberattack_ocpp16_fdi_chargingprofile"
            mitre = ["T1565"]
        elif denied > 0:
            label = "cyberattack_ocpp16_doc_idtag"
            mitre = ["T1078"]
        else:
            # Taxonomy vocabulary (#34): evidence that fits no documented
            # class is reported as the explicit ``unknown`` value, not free text.
            label = UNKNOWN_LABEL
            mitre = ["T1046"]
        confidence = max(
            (float(item.get("score", 0.0)) for item in serialized_window.get("indicators", [])),
            default=0.0,
        )
        elapsed = (time.perf_counter() - started) * 1000
        return LLMAssessment(label=label, mitre=mitre, confidence=confidence), elapsed


class OpenAICompatibleReasoningClient:
    """Minimal OpenAI-compatible chat-completions client."""

    def __init__(self, config: EngineConfig):
        config.assert_llm_allowed()
        self.base_url = config.llm_base_url.rstrip("/")
        self.name = config.llm_model
        self.version = "endpoint-configured"
        self.timeout = config.llm_timeout_seconds
        self.prompt_labels = allowed_prompt_labels(config.scope_threat_classes)

    def assess(self, serialized_window: dict[str, Any]) -> tuple[LLMAssessment, float]:
        prompt = (
            "You are the secAnoD T2 reasoning component. Classify the anomalous "
            "network/OCPP feature window. Return only a JSON object with keys "
            "label (string), mitre (array of MITRE technique ids) and confidence "
            "(number from 0 to 1). The label MUST be exactly one of these "
            f"canonical values: {', '.join(self.prompt_labels)}. Do not invent "
            "labels or paraphrases; use 'benign' when nothing is anomalous and "
            "'unknown' when the evidence fits no permitted class. Do not invent "
            "evidence absent from the features.\n"
            f"Window JSON: {json.dumps(serialized_window, sort_keys=True)}"
        )
        body = {
            "model": self.name,
            "messages": [
                {"role": "system", "content": "Return machine-readable JSON only."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0,
            "response_format": {"type": "json_object"},
        }
        started = time.perf_counter()
        try:
            with httpx.Client(timeout=self.timeout, trust_env=False) as client:
                response = client.post(f"{self.base_url}/chat/completions", json=body)
                response.raise_for_status()
                content = response.json()["choices"][0]["message"]["content"]
                if not isinstance(content, str):
                    raise TypeError("message content is not a string")
        except (httpx.HTTPError, json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"LLM endpoint call failed: {exc}") from exc
        elapsed = (time.perf_counter() - started) * 1000
        return parse_assessment(content), elapsed


def parse_assessment(content: str) -> LLMAssessment:
    match = re.search(r"\{.*\}", content, flags=re.DOTALL)
    if not match:
        raise LLMError("LLM response did not contain a JSON object")
    try:
        return LLMAssessment.model_validate(json.loads(match.group(0)))
    except (json.JSONDecodeError, ValidationError) as exc:
        raise LLMError(f"LLM response JSON is invalid: {exc}") from exc
