"""T1 feature-based anomaly detection with isolation forests."""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from secanod_llm_engine.features import numeric_features as _numeric_features
from secanod_llm_engine.models import EventWindow, NormalizedEvent, T1Indicator

MODEL_FORMAT_VERSION = "t1-isolation-forest-v1"


def feature_names(events: list[NormalizedEvent], signal: str) -> list[str]:
    names: set[str] = set()
    for event in events:
        if event.signal_type == signal:
            names.update(_numeric_features(event))
    return sorted(names)


def vectorise(events: list[NormalizedEvent], names: list[str]) -> np.ndarray:
    rows = []
    for event in events:
        features = _numeric_features(event)
        rows.append([features.get(name, 0.0) for name in names])
    return np.asarray(rows, dtype=float)


@dataclass
class SignalModel:
    signal: str
    features: list[str]
    model: IsolationForest

    def score_event(self, event: NormalizedEvent) -> tuple[bool, float]:
        values = vectorise([event], self.features)
        prediction = self.model.predict(values)[0]
        decision = float(self.model.decision_function(values)[0])
        # IsolationForest already uses zero as its decision boundary. The
        # logistic transform only maps the signed margin into the required
        # confidence range; it does not add another detection threshold.
        score = 1.0 / (1.0 + math.exp(decision))
        return prediction == -1, min(1.0, max(0.0, score))


class T1IsolationForestDetector:
    def __init__(self, models: dict[str, SignalModel]):
        self.models = models

    @classmethod
    def train(cls, events: list[NormalizedEvent], signals: list[str]) -> T1IsolationForestDetector:
        models: dict[str, SignalModel] = {}
        for signal in signals:
            if signal == "rule_alert":
                continue
            train_events = [
                event
                for event in events
                if event.signal_type == signal and (event.label in {None, "normal"})
            ]
            if not train_events:
                continue
            names = feature_names(train_events, signal)
            if not names:
                continue
            model = IsolationForest(random_state=0)
            model.fit(vectorise(train_events, names))
            models[signal] = SignalModel(signal=signal, features=names, model=model)
        return cls(models)

    def save(self, path: str | Path) -> None:
        joblib.dump({"format": MODEL_FORMAT_VERSION, "models": self.models}, Path(path))

    @classmethod
    def load(cls, path: str | Path) -> T1IsolationForestDetector:
        value: dict[str, Any] = joblib.load(Path(path))
        if value.get("format") != MODEL_FORMAT_VERSION:
            raise ValueError(f"unsupported T1 model format {value.get('format')!r}")
        return cls(value["models"])

    def inspect_window(self, window: EventWindow) -> list[T1Indicator]:
        indicators: list[T1Indicator] = []
        for signal in sorted({event.signal_type for event in window.events}):
            candidates = [event for event in window.events if event.signal_type == signal]
            if signal == "rule_alert":
                for event in candidates:
                    indicators.append(
                        T1Indicator(
                            signal=signal,
                            score=1.0,
                            source_event_id=event.event_id,
                            detector="mmt-security",
                        )
                    )
                continue
            model = self.models.get(signal)
            if model is None:
                continue
            scored: list[tuple[float, NormalizedEvent]] = []
            for event in candidates:
                anomalous, score = model.score_event(event)
                if anomalous:
                    scored.append((score, event))
            if scored:
                score, event = max(scored, key=lambda item: (item[0], item[1].event_id))
                indicators.append(
                    T1Indicator(
                        signal=signal,
                        score=score,
                        source_event_id=event.event_id,
                        detector="isolation_forest",
                    )
                )
        return indicators
