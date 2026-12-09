"""Event Store-backed adaptive statistical baselines."""

from __future__ import annotations

import copy
import hashlib
import json
import math
from collections import OrderedDict
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpx

from secanod_llm_engine.config import DEFAULT_STREAMING_ALLOWED_LATENESS_WINDOWS, EngineConfig
from secanod_llm_engine.features import finite_float, numeric_features
from secanod_llm_engine.models import EventWindow, NormalizedEvent, T1Indicator
from secanod_llm_engine.timeutil import format_z

RARE_EVENT_LABEL = "rare_legitimate"
BASELINE_MODEL_FORMAT = "streaming-gaussian-v1"
BASELINE_DETECTOR = "event-store-adaptive-baseline"
DEFAULT_Z_THRESHOLD = 3.0
MIN_TRAINING_SAMPLES = 2
SEEN_EVENT_ID_RETENTION_FLOOR = 1024
BASELINE_RECORD_CACHE_LIMIT = 128


class EventStoreBaselineError(RuntimeError):
    """Raised when the Event Store baseline API cannot complete an operation."""


def _parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _feature_fingerprint(features: dict[str, float]) -> str:
    canonical = json.dumps(features, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _feature_stat(features: dict[str, float], name: str) -> dict[str, Any]:
    stat = features.setdefault(name, {"count": 0, "mean": 0.0, "m2": 0.0})
    stat["count"] = int(stat.get("count", 0))
    stat["mean"] = float(stat.get("mean", 0.0))
    stat["m2"] = float(stat.get("m2", 0.0))
    return stat


def _update_welford(stats: dict[str, Any], values: dict[str, float]) -> None:
    for name, value in sorted(values.items()):
        stat = _feature_stat(stats, name)
        stat["count"] += 1
        delta = value - stat["mean"]
        stat["mean"] += delta / stat["count"]
        stat["m2"] += delta * (value - stat["mean"])


def _stddev(stat: dict[str, Any]) -> float:
    if stat["count"] < 2:
        return 0.0
    return math.sqrt(max(stat["m2"] / (stat["count"] - 1), 0.0))


def _rare_entry(event: NormalizedEvent, features: dict[str, float]) -> dict[str, Any]:
    return {
        "fingerprint": _feature_fingerprint(features),
        "label": RARE_EVENT_LABEL,
        "firstSeen": format_z(event.timestamp),
        "lastSeen": format_z(event.timestamp),
        "count": 1,
        "features": dict(sorted(features.items())),
    }


def validate_baseline_record(record: dict[str, Any]) -> None:
    """Validate the engine-owned shape in a baseline returned by the Event Store."""
    if record.get("status") not in {"training", "active", "retired"}:
        raise EventStoreBaselineError("stored baseline has an unsupported lifecycle status")
    parameters = record.get("parameters")
    if not isinstance(parameters, dict):
        raise EventStoreBaselineError("stored baseline parameters are not an object")
    lifecycle = parameters.get("lifecycle")
    model = parameters.get("model")
    if not isinstance(lifecycle, dict) or not isinstance(model, dict):
        raise EventStoreBaselineError("stored baseline lacks lifecycle or model objects")
    period = lifecycle.get("initialTrainingPeriodSeconds")
    if isinstance(period, bool) or not isinstance(period, int | float) or period <= 0:
        raise EventStoreBaselineError("stored baseline has an invalid training period")
    try:
        _parse_time(str(lifecycle.get("trainingStartedAt")))
    except (TypeError, ValueError) as exc:
        raise EventStoreBaselineError("stored baseline has an invalid training start time") from exc
    if model.get("format") != BASELINE_MODEL_FORMAT or not isinstance(
        model.get("featureStats"), dict
    ):
        raise EventStoreBaselineError("stored baseline uses an unsupported model format")
    if not isinstance(record.get("rareEvents", []), list):
        raise EventStoreBaselineError("stored baseline rareEvents is not a list")
    seen = model.setdefault("seenEventIds", [])
    if not isinstance(seen, list) or any(not isinstance(item, str) for item in seen):
        raise EventStoreBaselineError("stored baseline seenEventIds is not a string list")
    seen_times = model.setdefault("seenEventTimes", [])
    if not isinstance(seen_times, list) or any(finite_float(item) is None for item in seen_times):
        raise EventStoreBaselineError("stored baseline seenEventTimes is not a finite number list")
    if len(seen_times) > len(seen):
        raise EventStoreBaselineError("stored baseline seen event timestamps do not match ids")
    decisions = model.setdefault("anomalyDecisions", [])
    if not isinstance(decisions, list):
        raise EventStoreBaselineError("stored baseline anomalyDecisions is not a list")
    for decision in decisions:
        if not isinstance(decision, dict):
            raise EventStoreBaselineError("stored baseline anomaly decision is not an object")
        zscore = decision.get("zscore")
        converted_zscore = finite_float(zscore)
        finite_zscore = converted_zscore is not None and converted_zscore >= 0
        if (
            not isinstance(decision.get("eventId"), str)
            or not isinstance(decision.get("feature"), str)
            or (zscore != "infinite" and not finite_zscore)
        ):
            raise EventStoreBaselineError("stored baseline has an invalid anomaly decision")
    seen_ids = set(seen)
    decisions[:] = [decision for decision in decisions if decision["eventId"] in seen_ids]


class EventStoreBaselineClient:
    """Small client for the versioned Event Store baseline REST API."""

    def __init__(
        self,
        base_url: str,
        timeout_seconds: float = 10.0,
        client: httpx.Client | None = None,
    ):
        self._owns_client = client is None
        self._client = client or httpx.Client(
            base_url=base_url.rstrip("/"), timeout=timeout_seconds
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    @staticmethod
    def _path(entity: str, signal: str) -> str:
        return f"/v1/baselines/{quote(entity, safe='')}/{quote(signal, safe='')}"

    def get_baseline(self, entity: str, signal: str, uc: str) -> dict[str, Any] | None:
        response = self._client.get(self._path(entity, signal), params={"uc": uc})
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise EventStoreBaselineError(
                f"baseline read failed with HTTP {response.status_code}: {response.text}"
            )
        item = response.json()
        if not isinstance(item, dict):
            raise EventStoreBaselineError("baseline read returned a non-object response")
        return item

    def put_baseline(self, entity: str, signal: str, payload: dict[str, Any]) -> dict[str, Any]:
        response = self._client.put(self._path(entity, signal), json=payload)
        if response.status_code != 200:
            raise EventStoreBaselineError(
                f"baseline write failed with HTTP {response.status_code}: {response.text}"
            )
        item = response.json()
        if not isinstance(item, dict):
            raise EventStoreBaselineError("baseline write returned a non-object response")
        return item


class EventStoreBaselineDetector:
    """Maintain and score conservative per-entity Gaussian baselines.

    Training observations update running Welford statistics. After the configured
    initial training period, statistically anomalous events are not learned;
    normal events continue to update the baseline conservatively. Events labelled
    ``rare_legitimate`` are retained as feature fingerprints and exact repeats are
    suppressed instead of being converted into alerts.
    """

    def __init__(
        self,
        client: EventStoreBaselineClient,
        config: EngineConfig,
        record_cache_size: int = BASELINE_RECORD_CACHE_LIMIT,
    ):
        if (
            isinstance(record_cache_size, bool)
            or not isinstance(record_cache_size, int)
            or record_cache_size <= 0
        ):
            raise ValueError("record_cache_size must be a positive integer")
        self.client = client
        self.config = config
        self._record_cache_size = record_cache_size
        # Streaming keeps evidence for a fixed number of window lengths behind
        # the watermark; an event's containing window extends one further length.
        # CLI-created streams use the shared default, so this is the broadest
        # replay horizon the detector can derive without inventing a rate limit.
        # Retention memory is therefore bounded by the same replay working set
        # streaming already keeps, with a small processing-order floor for
        # overlapping-window and sparse offline replays.
        self._replay_retention_seconds = (
            DEFAULT_STREAMING_ALLOWED_LATENESS_WINDOWS + 1
        ) * config.window_seconds
        self._records: OrderedDict[tuple[str, str, str], dict[str, Any]] = OrderedDict()
        self._new_keys: set[tuple[str, str, str]] = set()

    @staticmethod
    def _new_record(config: EngineConfig, started_at: datetime) -> dict[str, Any]:
        return {
            "status": "training",
            "parameters": {
                "lifecycle": {
                    "initialTrainingPeriodSeconds": config.baseline_training_period_seconds,
                    "trainingStartedAt": format_z(started_at),
                    "updateMethod": "welford-conservative-v1",
                    "minimumTrainingSamples": MIN_TRAINING_SAMPLES,
                },
                "model": {
                    "format": BASELINE_MODEL_FORMAT,
                    "featureStats": {},
                    "seenEventIds": [],
                    "seenEventTimes": [],
                    "anomalyDecisions": [],
                },
            },
            "rareEvents": [],
        }

    def _load(self, window: EventWindow, signal: str) -> dict[str, Any]:
        key = (window.uc, window.entity_ip, signal)
        cached = self._records.get(key)
        if cached is not None:
            self._records.move_to_end(key)
            return cached
        loaded = self.client.get_baseline(window.entity_ip, signal, window.uc)
        if loaded is None or loaded.get("status") == "retired":
            first = min(event.timestamp for event in window.events)
            loaded = self._new_record(self.config, first)
            self._new_keys.add(key)
        validate_baseline_record(loaded)
        record = copy.deepcopy(loaded)
        self._records[key] = record
        # Baseline writes are synchronous before inspect_window returns, so an
        # LRU victim selected by a later load has no unwritten state to lose.
        while len(self._records) > self._record_cache_size:
            evicted_key, _evicted_record = self._records.popitem(last=False)
            self._new_keys.discard(evicted_key)
        return record

    @staticmethod
    def _stats(record: dict[str, Any]) -> dict[str, Any]:
        return record["parameters"]["model"]["featureStats"]

    @staticmethod
    def _decisions(record: dict[str, Any]) -> list[dict[str, Any]]:
        return record["parameters"]["model"].setdefault("anomalyDecisions", [])

    def _remember_seen(self, record: dict[str, Any], event_id: str, timestamp: datetime) -> bool:
        model = record["parameters"]["model"]
        seen_event_ids = model.setdefault("seenEventIds", [])
        seen_event_times = model.setdefault("seenEventTimes", [])
        event_time = timestamp.timestamp()
        if len(seen_event_times) > len(seen_event_ids):
            del seen_event_times[len(seen_event_ids) :]
        if len(seen_event_times) < len(seen_event_ids):
            # Records written before timestamped retention did not know the age
            # of existing ids. Treat them as current once, then let the normal
            # event-time horizon expire them deterministically.
            seen_event_times.extend([event_time] * (len(seen_event_ids) - len(seen_event_times)))
        already_seen = event_id in seen_event_ids
        if not already_seen:
            seen_event_ids.append(event_id)
            seen_event_times.append(event_time)

        newest = max(seen_event_times, default=event_time)
        cutoff = newest - self._replay_retention_seconds
        floor_index = max(0, len(seen_event_ids) - SEEN_EVENT_ID_RETENTION_FLOOR)
        retained_ids: list[str] = []
        retained_times: list[float] = []
        evicted_ids: list[str] = []
        for index, (item_id, item_time) in enumerate(
            zip(seen_event_ids, seen_event_times, strict=True)
        ):
            if item_time >= cutoff or index >= floor_index:
                retained_ids.append(item_id)
                retained_times.append(item_time)
            else:
                evicted_ids.append(item_id)
        if evicted_ids:
            seen_event_ids[:] = retained_ids
            seen_event_times[:] = retained_times
            evicted = set(evicted_ids)
            decisions = self._decisions(record)
            decisions[:] = [
                decision for decision in decisions if decision.get("eventId") not in evicted
            ]
        return already_seen

    def _stored_anomaly(self, record: dict[str, Any], event_id: str) -> dict[str, Any] | None:
        return next(
            (
                decision
                for decision in self._decisions(record)
                if decision.get("eventId") == event_id
            ),
            None,
        )

    def _record_anomaly(
        self, record: dict[str, Any], event_id: str, zscore: float, feature_name: str
    ) -> None:
        decision = {
            "eventId": event_id,
            "feature": feature_name,
            "zscore": "infinite" if math.isinf(zscore) else zscore,
        }
        decisions = self._decisions(record)
        for index, existing in enumerate(decisions):
            if existing.get("eventId") == event_id:
                decisions[index] = decision
                break
        else:
            decisions.append(decision)

    @staticmethod
    def _decision_zscore(decision: dict[str, Any]) -> float:
        zscore = decision["zscore"]
        return math.inf if zscore == "infinite" else float(zscore)

    def _training_complete(self, record: dict[str, Any], timestamp: datetime) -> bool:
        lifecycle = record["parameters"]["lifecycle"]
        started = _parse_time(str(lifecycle["trainingStartedAt"]))
        period = int(lifecycle["initialTrainingPeriodSeconds"])
        return timestamp >= started + timedelta(seconds=period)

    def _record_rare(
        self, record: dict[str, Any], event: NormalizedEvent, features: dict[str, float]
    ) -> bool:
        fingerprint = _feature_fingerprint(features)
        entries = record.setdefault("rareEvents", [])
        for entry in entries:
            if entry.get("fingerprint") == fingerprint:
                entry["count"] = int(entry.get("count", 0)) + 1
                entry["lastSeen"] = format_z(event.timestamp)
                return True
        entries.append(_rare_entry(event, features))
        return True

    @staticmethod
    def _matches_rare(record: dict[str, Any], features: dict[str, float]) -> dict[str, Any] | None:
        fingerprint = _feature_fingerprint(features)
        return next(
            (
                entry
                for entry in record.get("rareEvents", [])
                if entry.get("fingerprint") == fingerprint
            ),
            None,
        )

    def _anomaly(
        self, record: dict[str, Any], features: dict[str, float]
    ) -> tuple[float, str] | None:
        best: tuple[float, str] | None = None
        stats = self._stats(record)
        total_samples = max((int(stat.get("count", 0)) for stat in stats.values()), default=0)
        if total_samples < MIN_TRAINING_SAMPLES:
            return None
        for name, value in sorted(features.items()):
            stat = stats.get(name)
            if stat is None or int(stat.get("count", 0)) < MIN_TRAINING_SAMPLES:
                continue
            mean = float(stat["mean"])
            stddev = _stddev(stat)
            difference = abs(value - mean)
            zscore = (math.inf if difference else 0.0) if stddev == 0.0 else difference / stddev
            if zscore >= DEFAULT_Z_THRESHOLD and (best is None or zscore > best[0]):
                best = (zscore, name)
        return best

    def _write(
        self,
        window: EventWindow,
        signal: str,
        record: dict[str, Any],
        version_time: datetime,
    ) -> None:
        payload = {
            "uc": window.uc,
            "dataClass": self.config.dataset_classification,
            "status": record["status"],
            "versionTime": format_z(version_time),
            "parameters": record["parameters"],
            "rareEvents": record.get("rareEvents", []),
        }
        self.client.put_baseline(window.entity_ip, signal, payload)

    def close(self) -> None:
        self.client.close()

    def inspect_window(self, window: EventWindow) -> list[T1Indicator]:
        indicators: list[T1Indicator] = []
        # Trigger-only MMT event reports are first-class network-event evidence
        # in MMTEvidenceDetector. They are not representative normal telemetry,
        # so the same report must not also train or trigger network_flow baselines.
        baseline_events = [
            event
            for event in window.events
            if event.signal_type != "rule_alert" and event.source_type != "mmt_event"
        ]
        signals = sorted({event.signal_type for event in baseline_events})
        for signal in signals:
            events = sorted(
                (event for event in baseline_events if event.signal_type == signal),
                key=lambda item: (item.timestamp, item.event_id),
            )
            if not events:
                continue
            record = self._load(window, signal)
            dirty = False
            strongest: tuple[float, str, NormalizedEvent] | None = None
            for event in events:
                features = numeric_features(event)
                if not features:
                    continue
                # Event ids bound learning idempotency and the replay-decision
                # horizon. A stored positive decision is authoritative for a
                # redelivery; absence of one means the first decision was negative.
                already_seen = self._remember_seen(record, event.event_id, event.timestamp)
                if not already_seen:
                    dirty = True
                in_initial_training = not self._training_complete(record, event.timestamp)
                if record["status"] == "training" and not in_initial_training:
                    record["status"] = "active"
                    dirty = True
                if event.label == RARE_EVENT_LABEL:
                    if not already_seen:
                        dirty = self._record_rare(record, event, features) or dirty
                    continue
                matched = None if already_seen else self._matches_rare(record, features)
                if in_initial_training:
                    if not already_seen:
                        if matched is not None:
                            matched["count"] = int(matched.get("count", 0)) + 1
                            matched["lastSeen"] = format_z(event.timestamp)
                            dirty = True
                        elif event.label in {None, "normal"}:
                            _update_welford(self._stats(record), features)
                            dirty = True
                    continue
                if already_seen:
                    decision = self._stored_anomaly(record, event.event_id)
                    if decision is not None:
                        zscore = self._decision_zscore(decision)
                        feature_name = str(decision["feature"])
                        if strongest is None or zscore > strongest[0]:
                            strongest = (zscore, feature_name, event)
                    continue
                if matched is not None:
                    matched["count"] = int(matched.get("count", 0)) + 1
                    matched["lastSeen"] = format_z(event.timestamp)
                    dirty = True
                    continue
                anomaly = self._anomaly(record, features)
                if anomaly is not None:
                    zscore, feature_name = anomaly
                    self._record_anomaly(record, event.event_id, zscore, feature_name)
                    dirty = True
                    if strongest is None or zscore > strongest[0]:
                        strongest = (zscore, feature_name, event)
                    continue
                if event.label in {None, "normal"}:
                    _update_welford(self._stats(record), features)
                    dirty = True
            key = (window.uc, window.entity_ip, signal)
            if dirty or key in self._new_keys:
                self._write(window, signal, record, events[-1].timestamp)
                self._new_keys.discard(key)
            if strongest is not None:
                zscore, feature_name, event = strongest
                score = (
                    1.0
                    if math.isinf(zscore)
                    else min(1.0, 0.5 + zscore / (2 * DEFAULT_Z_THRESHOLD))
                )
                indicators.append(
                    T1Indicator(
                        signal=signal,
                        score=score,
                        source_event_id=event.event_id,
                        detector=f"{BASELINE_DETECTOR}:{feature_name}",
                    )
                )
        return indicators
