from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

STIX_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
OUT = Path("tests/fixtures/d1")


def uuid4like(name: str) -> str:
    raw = bytearray(uuid.uuid5(STIX_NAMESPACE, name).bytes)
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(raw)))


def sco_id(kind: str, value: str) -> str:
    return f"{kind}--{uuid.uuid5(STIX_NAMESPACE, json.dumps({'value': value}, separators=(',', ':')))}"


def iso(ts: float, ms: bool = True) -> str:
    precision = "milliseconds" if ms else "microseconds"
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec=precision).replace("+00:00", "Z")


def attrs(**kwargs):
    return [[key, value] for key, value in kwargs.items()]


def event(ts: float, description: str, attributes):
    return {"timestamp": ts, "description": description, "attributes": attributes}


def stix_bundle(
    scenario: str,
    rule_id: str,
    description: str,
    alert_ts: float,
    trace: list[dict],
    ips: list[str],
    macs: list[str] | None = None,
    priority: str = "high",
):
    macs = macs or []
    trace_json = json.dumps(trace, separators=(",", ":"), ensure_ascii=False)
    namespace = f"secanod-xai-fixture|{scenario}|{rule_id}|{alert_ts:.6f}|{trace_json}"
    bundle_id = f"bundle--{uuid4like(namespace + '|bundle')}"
    observed_id = f"observed-data--{uuid4like(namespace + '|observed-data')}"
    attack_id = f"x-attack-type--{uuid4like(namespace + '|x-attack-type')}"
    identity_id = f"identity--{uuid4like('secanod-xai-fixture-probe|' + scenario)}"
    objects = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": "1970-01-01T00:00:00.000Z",
            "modified": "1970-01-01T00:00:00.000Z",
            "name": "MMT-Probe 0",
            "identity_class": "system",
            "extensions": {
                "x-probe-id-ext": {
                    "extension_type": "property-extension",
                    "probe-id": 0,
                    "input-source": f"synthetic-{scenario}.pcap",
                }
            },
        },
        {
            "type": "observed-data",
            "spec_version": "2.1",
            "id": observed_id,
            "created": iso(alert_ts),
            "modified": iso(alert_ts),
            "first_observed": iso(alert_ts, ms=False),
            "last_observed": iso(alert_ts, ms=False),
            "number_observed": 1,
            "object_refs": [sco_id("ipv4-addr", ip) for ip in ips]
            + [sco_id("mac-addr", mac) for mac in macs]
            + [attack_id],
            "created_by_ref": identity_id,
            "extensions": {
                "x-observed-data-ext": {
                    "extension_type": "property-extension",
                    "description": description,
                    "event_trace": trace,
                }
            },
        },
    ]
    objects.extend(
        {"type": "ipv4-addr", "spec_version": "2.1", "id": sco_id("ipv4-addr", ip), "value": ip} for ip in ips
    )
    objects.extend(
        {"type": "mac-addr", "spec_version": "2.1", "id": sco_id("mac-addr", mac), "value": mac}
        for mac in macs
    )
    objects.append(
        {
            "type": "x-attack-type",
            "id": attack_id,
            "name": description,
            "created": iso(alert_ts),
            "modified": iso(alert_ts),
            "extensions": {
                "x-attack-type-ext": {
                    "extension_type": "new-sdo",
                    "priority": priority,
                    "verdict": "detected",
                    "rule_type": "attack",
                }
            },
            "external_references": [{"source_name": "mmt-security", "external_id": rule_id}],
        }
    )
    return {"type": "bundle", "id": bundle_id, "objects": objects}


def write(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main():
    attacker_mac = "02:00:00:00:00:aa"
    victim_mac = "02:00:00:00:00:21"
    gateway_mac = "02:00:00:00:00:01"

    arp_desc = "IPv4 address conflict detection (RFC5227). Possible ARP poisoning."
    for scenario, base in (("a1", 1700000000.0), ("a2", 1700000100.0)):
        trace = [
            event(
                base + 0.1,
                "An ARP who was requested",
                attrs(
                    **{
                        "arp.ar_op": 1,
                        "arp.ar_sip": "10.0.0.21",
                        "arp.ar_tip": "10.0.0.1",
                        "arp.ar_sha": attacker_mac,
                        "ethernet.src": attacker_mac,
                    }
                ),
            ),
            event(
                base + 0.6,
                "An ARP reply with MAC address",
                attrs(
                    **{
                        "arp.ar_op": 2,
                        "arp.ar_sip": "10.0.0.1",
                        "arp.ar_tip": "10.0.0.21",
                        "arp.ar_sha": gateway_mac,
                        "ethernet.src": gateway_mac,
                    }
                ),
            ),
            event(
                base + 1.1,
                "An ARP reply but with different MAC address",
                attrs(
                    **{
                        "arp.ar_op": 2,
                        "arp.ar_sip": "10.0.0.1",
                        "arp.ar_tip": "10.0.0.21",
                        "arp.ar_sha": attacker_mac,
                        "ethernet.src": attacker_mac,
                    }
                ),
            ),
        ]
        write(
            OUT / scenario / "arp-conflict-rule4.stix.json",
            stix_bundle(
                scenario,
                "4",
                arp_desc,
                base + 1.5,
                trace,
                ["10.0.0.1"],
                [attacker_mac, gateway_mac, victim_mac],
            ),
        )

    charging_desc = "OCPP 1.6-J SetChargingProfile with a charging limit above the site maximum (MMT_SEC_OCPP_MAX_CURRENT_A, default 32 A; MMT_SEC_OCPP_MAX_POWER_W, default 22000 W)"
    charging_trace = [
        event(
            1700000005.0,
            "OCPP SetChargingProfile CALL with a limit above the maximum",
            attrs(
                **{
                    "ip.src": "10.0.0.1",
                    "ip.dst": "10.0.0.21",
                    "tcp.src_port": 9000,
                    "tcp.dest_port": 50010,
                    "OCPP_EXAMPLE.message_type_id": 2,
                    "OCPP_EXAMPLE.action": "SetChargingProfile",
                    "OCPP_EXAMPLE.charging_limit_x10": 900,
                    "OCPP_EXAMPLE.charging_rate_unit": "A",
                }
            ),
        )
    ]
    write(
        OUT / "a1" / "charging-profile-rule231.stix.json",
        stix_bundle("a1", "231", charging_desc, 1700000005.1, charging_trace, ["10.0.0.1", "10.0.0.21"]),
    )

    redirect_desc = "4 consecutive ICMP redirect packets. Possibly ICMP redirect flood."
    redirect_trace = [
        event(
            1700000110.0 + index,
            f"ICMP redirect packet {index + 1}",
            attrs(
                **{
                    "icmp.type": 5,
                    "ip.src": "10.0.0.1",
                    "ip.dst": "10.0.0.21",
                }
            ),
        )
        for index in range(4)
    ]
    redirect_trace[0]["description"] = "Context: ICMP redirect"
    for index in range(1, 4):
        redirect_trace[index]["description"] = f"Trigger: consecutive ICMP redirect packet {index + 1}"
    write(
        OUT / "a2" / "icmp-redirect-rule20.stix.json",
        stix_bundle("a2", "20", redirect_desc, 1700000113.5, redirect_trace, ["10.0.0.1", "10.0.0.21"]),
    )

    heartbeat_desc = "OCPP 1.6-J Heartbeat flooding: a charge point session sends more Heartbeat CALLs than MMT_SEC_OCPP_HEARTBEAT_LIMIT (default 10) within MMT_SEC_OCPP_HEARTBEAT_WINDOW_S (default 10) seconds"
    heartbeat_trace = [
        event(
            1700000004.0,
            "OCPP Heartbeat CALL over the session's limit",
            attrs(
                **{
                    "meta.utime": 1700000004.0,
                    "ip.src": "10.0.0.11",
                    "ip.dst": "10.0.0.1",
                    "tcp.src_port": 50001,
                    "tcp.dest_port": 9000,
                    "OCPP_EXAMPLE.message_type_id": 2,
                    "OCPP_EXAMPLE.action": "Heartbeat",
                }
            ),
        )
    ]
    heartbeat_bundle = stix_bundle(
        "a3", "230", heartbeat_desc, 1700000004.1, heartbeat_trace, ["10.0.0.11", "10.0.0.1"]
    )
    write(OUT / "a3" / "heartbeat-flood-rule230.stix.json", heartbeat_bundle)

    syn_desc = "Probable SYN flooding attack (Half TCP handshake without TCP RST)"
    syn_trace = [
        event(
            1700000200.0,
            "TCP SYN packet",
            attrs(
                **{
                    "tcp.flags": 2,
                    "ip.src": "10.0.0.31",
                    "ip.dst": "10.0.0.1",
                    "tcp.src_port": 41000,
                    "tcp.dest_port": 9000,
                }
            ),
        ),
        event(
            1700000200.1,
            "TCP [SYN, ACK] packet",
            attrs(
                **{
                    "tcp.flags": 18,
                    "ip.src": "10.0.0.1",
                    "ip.dst": "10.0.0.31",
                    "tcp.src_port": 9000,
                    "tcp.dest_port": 41000,
                }
            ),
        ),
        event(
            1700000200.2,
            "Repeated TCP SYN packet for another rejected charge-point session",
            attrs(
                **{
                    "tcp.flags": 2,
                    "ip.src": "10.0.0.32",
                    "ip.dst": "10.0.0.1",
                    "tcp.src_port": 41001,
                    "tcp.dest_port": 9000,
                    "websocket.path": "/ocpp/fake-cp-032",
                }
            ),
        ),
        event(
            1700000200.3,
            "HTTP 404 response to rejected WebSocket session establishment",
            attrs(
                **{
                    "http.status_code": 404,
                    "ip.src": "10.0.0.1",
                    "ip.dst": "10.0.0.32",
                    "tcp.src_port": 9000,
                    "tcp.dest_port": 41001,
                    "websocket.path": "/ocpp/fake-cp-032",
                }
            ),
        ),
    ]
    write(
        OUT / "a4" / "unauthorised-connection-flood-rule56.stix.json",
        stix_bundle("a4", "56", syn_desc, 1700000200.4, syn_trace, ["10.0.0.32", "10.0.0.1"]),
    )

    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1 -- non-security deterministic id; usedforsecurity=False
    detection_id = "det-" + hashlib.sha1(b"secanod-xai-o5-fixture", usedforsecurity=False).hexdigest()
    detection = {
        "eventId": "7b2a2c02-ec4c-4fbb-a6ee-4f13f9c90001",
        "eventType": "AnomalyClassified",
        "eventSource": "secanod.llm-engine.poc",
        "timestamp": "2023-11-14T22:13:25.000Z",
        "specVersion": "1.0",
        "payload": {
            "detectionId": detection_id,
            "uc": "UC5",
            "entity": {"ip": "10.0.0.11", "assetId": "charge-point-011"},
            "window": {"start": "2023-11-14T22:13:15.000Z", "end": "2023-11-14T22:13:25.000Z"},
            "label": "heartbeat-flood",
            "mitre": ["T1499"],
            "confidence": 0.93,
            "priority": "high",
            "indicators": [
                {"signal": "ocpp heartbeat rate", "score": 0.95},
                {"signal": "tcp session rate", "score": 0.81},
            ],
            "relatedRuleAlerts": [heartbeat_bundle["id"]],
            "model": {"name": "statistical-baseline", "version": "poc", "profile": "central"},
        },
    }
    write(Path("tests/fixtures/o5-detection.json"), detection)

    write(
        OUT / "ground-truth.json",
        {
            "source": "synthetic fixtures derived from the public Federated OCPP 1.6 Intrusion Detection Dataset attack descriptions (Zenodo 14887131); no captured UC or personal data",
            "attacks": {
                "a1": {
                    "name": "Charging Profile Manipulation",
                    "expected_cause": "MiTM through ARP poisoning",
                },
                "a2": {
                    "name": "Denial of Charge",
                    "expected_cause": "MiTM through ARP/ICMP redirect evidence",
                },
                "a3": {"name": "Heartbeat Flooding DoS", "expected_cause": "Heartbeat flood"},
                "a4": {
                    "name": "Unauthorized Access",
                    "expected_cause": "unauthorised access / connection flood",
                },
            },
        },
    )

    write(
        OUT / "README.json",
        {
            "note": "Synthetic D1-inspired STIX 2.1 fixtures. They are generated by scripts/generate_d1_fixtures.py and contain no dataset payloads or UC data."
        },
    )


if __name__ == "__main__":
    main()
