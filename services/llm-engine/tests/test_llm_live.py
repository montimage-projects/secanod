import os

import pytest

from secanod_llm_engine.config import EngineConfig
from secanod_llm_engine.detection.llm import OpenAICompatibleReasoningClient


@pytest.mark.live_llm
@pytest.mark.skipif(
    os.environ.get("SECANOD_RUN_LIVE_LLM") != "1", reason="optional live on-prem LLM test disabled"
)
def test_live_llm_returns_valid_assessment():
    client = OpenAICompatibleReasoningClient(EngineConfig())
    assessment, latency = client.assess(
        {
            "uc": "UC5",
            "entity": {"ip": "192.0.2.10"},
            "window": {"start": "2026-01-01T00:00:00Z", "end": "2026-01-01T00:00:10Z"},
            "feature_summary": {"flow_total_ocpp16_heartbeat_packets": 50.0},
            "indicators": [
                {"signal": "network_flow", "score": 0.9},
                {"signal": "application_behavior", "score": 0.8},
            ],
        }
    )
    assert assessment.label
    assert 0 <= assessment.confidence <= 1
    assert latency >= 0
