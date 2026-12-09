"""Normalise public OCPP flow CSV files used as the UC flow source."""

from __future__ import annotations

import csv
import gzip
import io
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from secanod_llm_engine.models import NormalizedEvent

APP_NETWORK_FEATURES = [
    "total_flow_packets",
    "total_fw_packets",
    "total_bw_packets",
    "flow_duration",
    "flow_down_up_ratio",
    "flow_total_SYN_flag",
    "flow_total_RST_flag",
    "flow_total_PSH_flag",
    "flow_total_ACK_flag",
    "flow_total_URG_flag",
    "flow_total_FIN_flag",
    "flow_websocket_packts_per_second",
    "flow_websocket_bytes_per_second",
    "flow_total_websocket_ping_packets",
    "flow_total_websocket_pong_packets",
    "flow_total_websocket_close_packets",
    "flow_total_websocket_data_messages",
]

APP_OCPP_FEATURES = [
    "flow_total_ocpp16_heartbeat_packets",
    "flow_total_ocpp16_resetHard_packets",
    "flow_total_ocpp16_resetSoft_packets",
    "flow_total_ocpp16_unlockconnector_packets",
    "flow_total_ocpp16_starttransaction_packets",
    "flow_total_ocpp16_remotestarttransaction_packets",
    "flow_total_ocpp16_authorize_not_accepted_packets",
    "flow_total_ocpp16_setchargingprofile_packets",
    "flow_avg_ocpp16_setchargingprofile_limit",
    "flow_max_ocpp16_setchargingprofile_limit",
    "flow_min_ocpp16_setchargingprofile_limit",
    "flow_total_ocpp16_metervalues",
    "flow_min_ocpp16_metervalues_soc",
    "flow_max_ocpp16_metervalues_soc",
    "flow_avg_ocpp16_metervalues_wh_diff",
    "flow_max_ocpp16_metervalues_wh_diff",
    "flow_min_ocpp16_metervalues_wh_diff",
]


def _open_text(path: str | Path) -> TextIO:
    path = Path(path)
    if path.suffix == ".gz":
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8-sig", newline="")
    return path.open(encoding="utf-8-sig", newline="")


def _number(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _app_timestamp(row: dict[str, str]) -> datetime:
    # OCPPFlowMeter writes microseconds since the Unix epoch.
    return datetime.fromtimestamp(_number(row.get("flow_start_timestamp")) / 1_000_000, tz=UTC)


def _cic_timestamp(value: str) -> datetime:
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=UTC)
        except ValueError:
            pass
    raise ValueError(f"unsupported CICFlowMeter timestamp {value!r}")


def _stable_id(flow_id: str, signal: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"flow:{flow_id}:{signal}"))


def _ocpp_app_events(row: dict[str, str], uc: str) -> list[NormalizedEvent]:
    flow_id = row.get("flow_id") or "unknown"
    timestamp = _app_timestamp(row)
    entity = row.get("src_ip") or "unknown"
    label = row.get("label") or None
    common = {
        "uc": uc,
        "timestamp": timestamp,
        "entity_ip": entity,
        "label": label,
        "dataset_classification": "public",
    }
    endpoints = {
        "flow_id": flow_id,
        "protocol": "OCPP_EXAMPLE",
        "src_ip": row.get("src_ip", ""),
        "dst_ip": row.get("dst_ip", ""),
        "src_port": _number(row.get("src_port")),
        "dst_port": _number(row.get("dst_port")),
    }
    return [
        NormalizedEvent(
            event_id=_stable_id(flow_id, "network_flow"),
            signal_type="network_flow",
            source_type="ocppflowmeter",
            attributes={
                **endpoints,
                **{k: _number(row.get(k)) for k in APP_NETWORK_FEATURES},
            },
            **common,
        ),
        NormalizedEvent(
            event_id=_stable_id(flow_id, "application_behavior"),
            signal_type="application_behavior",
            source_type="ocppflowmeter",
            attributes={**endpoints, **{k: _number(row.get(k)) for k in APP_OCPP_FEATURES}},
            **common,
        ),
    ]


def iter_ocpp_app_csv_chunks(
    path: str | Path, uc: str = "UC5", chunk_size: int = 10_000
) -> Iterator[list[NormalizedEvent]]:
    """Yield OCPPFlowMeter rows as bounded chunks of normalized events."""
    if chunk_size <= 0:
        raise ValueError("chunk size must be positive")
    chunk: list[NormalizedEvent] = []
    rows = 0
    with _open_text(path) as handle:
        for row in csv.DictReader(handle):
            chunk.extend(_ocpp_app_events(row, uc))
            rows += 1
            if rows == chunk_size:
                yield chunk
                chunk = []
                rows = 0
    if chunk:
        yield chunk


def load_ocpp_app_csv(path: str | Path, uc: str = "UC5") -> list[NormalizedEvent]:
    """Load OCPPFlowMeter rows as two independent feature-family signals."""
    return [event for chunk in iter_ocpp_app_csv_chunks(path, uc=uc) for event in chunk]


def load_cicflow_csv(path: str | Path, uc: str = "UC5") -> list[NormalizedEvent]:
    """Load a CICFlowMeter CSV as network-flow events."""
    events: list[NormalizedEvent] = []
    with _open_text(path) as handle:
        for row in csv.DictReader(handle):
            flow_id = row.get("Flow ID") or "unknown"
            numeric: dict[str, float] = {}
            for key, value in row.items():
                if key in {"Flow ID", "Src IP", "Dst IP", "Timestamp", "Label"}:
                    continue
                numeric[key] = _number(value)
            events.append(
                NormalizedEvent(
                    event_id=_stable_id(flow_id, "cic_network_flow"),
                    uc=uc,
                    timestamp=_cic_timestamp(row.get("Timestamp", "")),
                    entity_ip=row.get("Src IP") or "unknown",
                    signal_type="network_flow",
                    source_type="cicflowmeter",
                    attributes={
                        **numeric,
                        "flow_id": flow_id,
                        "src_ip": row.get("Src IP", ""),
                        "dst_ip": row.get("Dst IP", ""),
                    },
                    label=row.get("Label") or None,
                    dataset_classification="public",
                )
            )
    return events
