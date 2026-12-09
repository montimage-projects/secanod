"""Constrained POC LTL rule generator.

The generator is deliberately narrow: it handles the P1 OCPP A3 case, but the
implementation now follows the missing pieces called out by F58/F59: a target
context and the complete plugin attribute catalogue are explicit inputs and
are validated before rendering the LTL XML template.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secanod_llm_engine.timeutil import UTC, format_z

PACKAGE_DIR = Path(__file__).resolve().parent
TEMPLATE_PATH = PACKAGE_DIR / "templates" / "ocpp_heartbeat_flood.xml"


class RuleGenerationError(ValueError):
    """Raised when target context or catalogue is inconsistent."""


@dataclass(frozen=True)
class GeneratedRule:
    rule_id: str
    xml: str
    target: dict[str, Any]
    catalogue_attributes: list[str]


def load_json(path: str | Path) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as handle:
        return json.load(handle)


def generate_ocpp_heartbeat_rule(
    target_path: str | Path, catalogue_path: str | Path
) -> GeneratedRule:
    target = load_json(target_path)
    catalogue = load_json(catalogue_path)
    if target.get("protocol") != catalogue.get("protocol"):
        raise RuleGenerationError("target protocol is absent from the plugin catalogue")
    if target.get("action") != "Heartbeat" or int(target.get("message_type_id", 0)) != 2:
        raise RuleGenerationError("the P1 generator supports only OCPP Heartbeat CALL flooding")
    names = {item["name"] for item in catalogue.get("attributes", [])}
    required = {"message_type_id", "action"}
    if not required.issubset(names):
        raise RuleGenerationError("plugin catalogue lacks attributes required by the target")
    transport = set(catalogue.get("transport_attributes", []))
    if not {"ip.src", "tcp.src_port", "meta.utime"}.issubset(transport):
        raise RuleGenerationError("transport catalogue lacks session/time attributes")
    xml = TEMPLATE_PATH.read_text(encoding="utf-8")
    for token in (
        "OCPP_EXAMPLE.message_type_id",
        "OCPP_EXAMPLE.action",
        "#em_ocpp_heartbeat_flood",
    ):
        if token not in xml:
            raise RuleGenerationError(f"generated rule template lost required token {token}")
    digest = hashlib.sha256((xml + json.dumps(target, sort_keys=True)).encode()).hexdigest()[:12]
    attributes = [f"{catalogue['protocol']}.{name}" for name in sorted(names)]
    return GeneratedRule(
        rule_id=f"ocpp-heartbeat-flood-{digest}",
        xml=xml,
        target=target,
        catalogue_attributes=attributes + sorted(transport),
    )


class DockerMMTCompiler:
    """Compile rules with the prefixed plugin-enabled MMT builder image."""

    def __init__(self, image: str = "secanod-llm-engine-mmt-ocpp:poc"):
        self.image = image

    def compile(
        self, rule_xml: str, workdir: str | Path, stem: str = "generated-rule"
    ) -> tuple[bool, str, Path | None]:
        directory = Path(workdir)
        directory.mkdir(parents=True, exist_ok=True)
        xml_path = directory / f"{stem}.xml"
        so_path = directory / f"{stem}.so"
        xml_path.write_text(rule_xml, encoding="utf-8")
        name = f"secanod-llm-engine-rule-compile-{uuid.uuid4().hex[:12]}"
        command = [
            "docker",
            "run",
            "--rm",
            "--name",
            name,
            "--network",
            "none",
            "--user",
            f"{__import__('os').getuid()}:{__import__('os').getgid()}",
            "-v",
            f"{directory.resolve()}:/data",
            "--entrypoint",
            "/opt/mmt/security/bin/compile_rule",
            self.image,
            f"/data/{stem}.so",
            f"/data/{stem}.xml",
        ]
        proc = subprocess.run(command, capture_output=True, text=True, check=False)  # noqa: S603 - fixed argv, no shell
        log = proc.stdout + proc.stderr
        return proc.returncode == 0 and so_path.exists(), log, so_path if so_path.exists() else None


def rule_envelope(
    generated: GeneratedRule,
    compile_log: str,
    scores: dict[str, Any],
    event_source: str,
    timestamp: Any,
) -> dict[str, Any]:
    detection_key = generated.rule_id + json.dumps(scores, sort_keys=True)
    return {
        "eventId": str(uuid.uuid5(uuid.NAMESPACE_URL, "secanod:" + detection_key)),
        "eventType": "RuleProposed",
        "eventSource": event_source,
        "timestamp": format_z(timestamp.astimezone(UTC)),
        "specVersion": "1.0",
        "payload": {
            "ruleId": generated.rule_id,
            "uc": generated.target["uc"],
            "target": {
                "attack": generated.target["attack"],
                "protocol": generated.target["protocol"],
                "description": generated.target["description"],
            },
            "attributeCatalogue": generated.catalogue_attributes,
            "ruleXml": generated.xml,
            "compileLog": compile_log,
            "scores": scores,
            "reviewStatus": "proposed",
        },
    }


def evaluate_rule230_fixture(rows: list[dict[str, str]]) -> dict[str, Any]:
    """Evaluate the documented aggregate-row proxy on golden OCPP rows."""
    groups = {
        "A1_fdi_chargingprofile": "cyberattack_ocpp16_fdi_chargingprofile",
        "A2_doc_idtag": "cyberattack_ocpp16_doc_idtag",
        "A3_dos_flooding_heartbeat": "cyberattack_ocpp16_dos_flooding_heartbeat",
    }
    result: dict[str, Any] = {}
    for case, label in groups.items():
        selected = [row for row in rows if row.get("label") == label]
        fired = [
            row
            for row in selected
            if float(row.get("flow_total_ocpp16_heartbeat_packets") or 0.0) > 10.0
        ]
        result[case] = {"rows": len(selected), "fired": len(fired)}
    result["fires_on_a3"] = result["A3_dos_flooding_heartbeat"]["fired"] > 0
    result["zero_fp_on_a1_a2"] = (
        result["A1_fdi_chargingprofile"]["fired"] == 0 and result["A2_doc_idtag"]["fired"] == 0
    )
    result["note"] = "aggregate-row proxy for rule 230 because the attack PCAPs are not vendored"
    return result
