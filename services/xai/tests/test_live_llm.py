from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

import pytest

from secanod_xai.bus import InMemoryBus
from secanod_xai.config import load_config
from secanod_xai.intake import load_inputs
from secanod_xai.service import XaiService

pytestmark = pytest.mark.live


@pytest.mark.skipif(
    os.environ.get("XAI_RUN_LIVE_LLM_TEST") != "1", reason="optional live on-prem LLM test disabled"
)
def test_live_on_prem_llm_generates_report():
    config = replace(load_config(), mode="llm")
    service = XaiService(config, publisher=InMemoryBus())
    alert = load_inputs([Path("tests/fixtures/d1/a3")], default_uc=config.uc)[0]
    report = service.process_alert(alert)
    assert report["payload"]["mode"] in {"llm", "template"}
    if report["payload"]["mode"] == "llm":
        assert "ev-" in report["payload"]["elements"]["what"]
