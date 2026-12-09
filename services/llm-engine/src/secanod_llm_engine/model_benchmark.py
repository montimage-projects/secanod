"""Benchmark a registered fine-tuned model through a local inference endpoint."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from secanod_llm_engine.finetuning import read_jsonl, sha256_file
from secanod_llm_engine.model_registry import ModelRegistry


def _local_url(url: str) -> str:
    host = urlparse(url).hostname
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("model benchmark endpoint must be local (127.0.0.1, localhost or ::1)")
    return url.rstrip("/")


def expected_label(row: dict[str, Any]) -> str:
    if isinstance(row.get("ground_truth_label"), str):
        return row["ground_truth_label"]
    try:
        value = json.loads(row["response"])
    except (KeyError, json.JSONDecodeError, TypeError) as exc:
        raise ValueError("benchmark rows need ground_truth_label or a JSON response label") from exc
    if not isinstance(value.get("label"), str):
        raise ValueError("benchmark response JSON must contain a string label")
    return value["label"]


def extract_label(text: str) -> str | None:
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start < 0 or end <= start:
            return None
        try:
            value = json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            return None
    if not isinstance(value, dict):
        return None
    label = value.get("label")
    return label if isinstance(label, str) else None


def generate_ollama(prompt: str, *, model: str, url: str, timeout: float = 60.0) -> str:
    try:
        response = httpx.post(
            f"{_local_url(url)}/api/generate",
            json={"model": model, "prompt": prompt, "stream": False, "format": "json"},
            timeout=timeout,
        )
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise RuntimeError(
            "local inference call failed; check that Ollama is running and the model exists"
        ) from exc
    body = response.json()
    text = body.get("response")
    if not isinstance(text, str):
        raise RuntimeError("inference endpoint returned no string response")
    return text


def benchmark_registered_model(
    *,
    registry_dir: str | Path,
    name: str,
    version: str,
    test_jsonl: str | Path,
    output_dir: str | Path,
    endpoint_url: str,
    inference_model: str | None = None,
) -> dict[str, Any]:
    endpoint = _local_url(endpoint_url)
    registry = ModelRegistry(registry_dir)
    card = registry.get(name, version)
    rows = read_jsonl(test_jsonl, require_response=False)
    model = inference_model or card.get("inference", {}).get("model")
    if not model:
        raise ValueError("model card has no inference.model; pass --inference-model")
    results = []
    correct = 0
    labels: dict[str, dict[str, int]] = {}
    for row in rows:
        expected = expected_label(row)
        generated = generate_ollama(row["prompt"], model=model, url=endpoint)
        predicted = extract_label(generated)
        hit = predicted == expected
        correct += int(hit)
        metrics = labels.setdefault(expected, {"total": 0, "correct": 0})
        metrics["total"] += 1
        metrics["correct"] += int(hit)
        results.append({"expected": expected, "predicted": predicted, "correct": hit})
    total = len(results)
    fingerprint = hashlib.sha256(
        json.dumps(
            {"model": [name, version, model], "test": sha256_file(test_jsonl)}, sort_keys=True
        ).encode()
    ).hexdigest()[:16]
    report = {
        "run_id": f"model-benchmark-{fingerprint}",
        "model": {"name": name, "version": version, "inference_model": model},
        "dataset": {
            "path": str(Path(test_jsonl).resolve()),
            "sha256": sha256_file(test_jsonl),
            "rows": total,
        },
        "accuracy": correct / total,
        "correct": correct,
        "total": total,
        "per_label": labels,
        "predictions": results,
    }
    directory = Path(output_dir) / report["run_id"]
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "benchmark.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (directory / "benchmark.md").write_text(
        f"# Model benchmark {report['run_id']}\n\n"
        f"Model `{name}:{version}`; rows: {total}; correct: {correct}; "
        f"accuracy: {report['accuracy']:.4f}.\n",
        encoding="utf-8",
    )
    registry.record_benchmark(
        name,
        version,
        {
            "run_id": report["run_id"],
            "accuracy": report["accuracy"],
            "correct": correct,
            "total": total,
            "dataset_sha256": report["dataset"]["sha256"],
        },
    )
    report["output"] = str(directory)
    return report
