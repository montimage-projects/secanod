from __future__ import annotations

import copy
import json
from typing import Any

from tests.conftest import load_fixture


def detection_dict(**overrides: Any) -> dict[str, Any]:
    bundle_id = load_fixture()["id"]
    detection = {
        "eventId": "9f3b8d8d-84b5-4bb1-a58f-4f2f4f879001",
        "eventType": "AnomalyClassified",
        "eventSource": "secanod.llm-engine.fixture",
        "timestamp": "2023-05-09T12:54:06.000Z",
        "specVersion": "1.0",
        "payload": {
            "detectionId": "det-fixture-rule20",
            "uc": "UC5",
            "entity": {"ip": "192.168.21.225", "assetId": None},
            "window": {"start": "2023-05-09T12:54:00.000Z", "end": "2023-05-09T12:54:10.000Z"},
            "label": "brute-force",
            "mitre": ["T1110"],
            "confidence": 0.87,
            "priority": "critical",
            "indicators": [{"signal": "netflow", "score": 0.74}],
            "relatedRuleAlerts": [bundle_id],
            "model": {"name": "fixture-classifier", "version": "v1", "profile": "central"},
        },
    }
    for key, value in overrides.items():
        if key == "payload":
            detection["payload"].update(value)
        else:
            detection[key] = value
    return detection


def detection_bytes(**overrides: Any) -> bytes:
    return json.dumps(detection_dict(**overrides), separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def mutated_detection(mutate) -> bytes:
    detection = copy.deepcopy(detection_dict())
    mutate(detection)
    return json.dumps(detection, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
