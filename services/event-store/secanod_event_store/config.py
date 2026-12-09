"""Runtime configuration from environment variables."""

import math
import os
from dataclasses import dataclass, field

from .models import validate_data_class
from .retention import RetentionPolicy, parse_retention_policy


def _bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    questdb_url: str = "http://127.0.0.1:19121"
    kafka_bootstrap_servers: str = "127.0.0.1:19123"
    kafka_group_id: str = "secanod-event-store-ingest"
    rule_alerts_topic: str = "secanod.int.rule-alerts"
    detections_topic: str = "secanod.int.detections"
    ingest_detections: bool = False
    uc: str = "UC1"
    data_class: str = "internal"
    schema_file: str = "schemas/tables.sql"
    request_timeout_seconds: float = 10.0
    retention_policy: RetentionPolicy = field(default_factory=RetentionPolicy)
    retention_sweep_interval_seconds: float = 3600.0

    def __post_init__(self) -> None:
        validate_data_class(self.data_class, "SECANOD_DATA_CLASS")
        if (
            not math.isfinite(self.retention_sweep_interval_seconds)
            or self.retention_sweep_interval_seconds <= 0
        ):
            raise ValueError("SECANOD_RETENTION_SWEEP_INTERVAL_SECONDS must be positive and finite")

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            questdb_url=os.getenv("QUESTDB_URL", cls.questdb_url),
            kafka_bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP_SERVERS", cls.kafka_bootstrap_servers),
            kafka_group_id=os.getenv("KAFKA_GROUP_ID", cls.kafka_group_id),
            rule_alerts_topic=os.getenv("RULE_ALERTS_TOPIC", cls.rule_alerts_topic),
            detections_topic=os.getenv("DETECTIONS_TOPIC", cls.detections_topic),
            ingest_detections=_bool(os.getenv("INGEST_DETECTIONS"), cls.ingest_detections),
            uc=os.getenv("SECANOD_UC", cls.uc),
            data_class=os.getenv("SECANOD_DATA_CLASS", cls.data_class),
            schema_file=os.getenv("SECANOD_SCHEMA_FILE", cls.schema_file),
            request_timeout_seconds=float(
                os.getenv("QUESTDB_TIMEOUT_SECONDS", str(cls.request_timeout_seconds))
            ),
            retention_policy=parse_retention_policy(os.getenv("SECANOD_RETENTION_POLICY")),
            retention_sweep_interval_seconds=float(
                os.getenv(
                    "SECANOD_RETENTION_SWEEP_INTERVAL_SECONDS",
                    str(cls.retention_sweep_interval_seconds),
                )
            ),
        )
