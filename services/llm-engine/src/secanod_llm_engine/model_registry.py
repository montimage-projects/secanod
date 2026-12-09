"""File-backed model registry with immutable versions and model cards."""

from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from secanod_llm_engine.finetuning import sha256_file


def _safe_name(value: str, label: str) -> str:
    if not value or any(
        char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
        for char in value
    ):
        raise ValueError(f"{label} may contain only letters, digits, dot, underscore and dash")
    if value in {".", ".."}:
        raise ValueError(f"{label} must be a model name, not a directory reference")
    return value


def hash_path(path: str | Path) -> str:
    source = Path(path)
    if source.is_file():
        return sha256_file(source)
    digest = hashlib.sha256()
    files = sorted(item for item in source.rglob("*") if item.is_file())
    if not files:
        raise ValueError(f"artifact {source} contains no files")
    for item in files:
        digest.update(str(item.relative_to(source)).encode())
        digest.update(sha256_file(item).encode())
    return digest.hexdigest()


def copy_artifact(artifact: str | Path, destination: Path) -> None:
    source = Path(artifact)
    if not source.exists():
        raise ValueError(f"artifact does not exist: {source}")
    if destination.exists():
        raise ValueError(f"registry artifact already exists: {destination}")
    if source.is_dir():
        shutil.copytree(source, destination)
    else:
        destination.mkdir(parents=True)
        shutil.copy2(source, destination / source.name)


class ModelRegistry:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.models = self.root / "models"

    def _reserve_version(self, model_dir: Path) -> tuple[Path, str]:
        """Atomically reserve the next free version directory.

        ``mkdir(exist_ok=False)`` fails instead of sharing a directory with a
        concurrent registration, so every registration owns the directory it
        later cleans up on failure.
        """
        existing = (
            sorted(item.name for item in model_dir.iterdir() if item.is_dir())
            if model_dir.exists()
            else []
        )
        number = (
            max(
                (int(item[1:]) for item in existing if item.startswith("v") and item[1:].isdigit()),
                default=0,
            )
            + 1
        )
        while True:
            version = f"v{number}"
            version_dir = model_dir / version
            try:
                version_dir.mkdir(parents=True, exist_ok=False)
            except FileExistsError:
                number += 1
                continue
            return version_dir, version

    def register(
        self,
        *,
        name: str,
        artifact: str | Path,
        base_model: str,
        framework: str,
        training_data: str | Path,
        training_config: str | Path | None = None,
        inference: dict[str, Any] | None = None,
        description: str = "",
    ) -> dict[str, Any]:
        name = _safe_name(name, "model name")
        model_dir = self.models / name
        artifact_source = Path(artifact).resolve()
        data_source = Path(training_data).resolve()
        config_source = Path(training_config).resolve() if training_config else None
        for label, source in (("artifact", artifact_source), ("training data", data_source)):
            if not source.exists():
                raise ValueError(f"{label} does not exist: {source}")
        if config_source is not None and not config_source.exists():
            raise ValueError(f"training config does not exist: {config_source}")
        version_dir, version = self._reserve_version(model_dir)
        destination = version_dir / "artifact"
        try:
            copy_artifact(artifact_source, destination)
            data_hash = sha256_file(data_source)
            config_hash = sha256_file(config_source) if config_source else None
            card = {
                "schema_version": "secanod-model-card-v1",
                "name": name,
                "version": version,
                "registered_at": datetime.now(tz=UTC).isoformat(),
                "framework": framework,
                "base_model": base_model,
                "artifact": {
                    "path": "artifact",
                    "sha256": hash_path(destination),
                    "kind": "directory" if artifact_source.is_dir() else "file",
                },
                "training": {
                    "data": str(data_source),
                    "data_sha256": data_hash,
                    "config": str(config_source) if config_source else None,
                    "config_sha256": config_hash,
                    "data_class": "synthetic-or-public",
                },
                "inference": inference or {},
                "benchmarks": [],
                "description": description,
            }
            (version_dir / "model-card.json").write_text(
                json.dumps(card, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        except Exception:
            shutil.rmtree(version_dir, ignore_errors=True)
            # remove the model hull only when no other version remains;
            # rmdir refuses non-empty directories, so a concurrent or
            # existing registration is never touched
            with contextlib.suppress(OSError):
                model_dir.rmdir()
            raise
        return card

    def card_path(self, name: str, version: str) -> Path:
        return (
            self.models
            / _safe_name(name, "model name")
            / _safe_name(version, "version")
            / "model-card.json"
        )

    def get(self, name: str, version: str) -> dict[str, Any]:
        path = self.card_path(name, version)
        if not path.exists():
            raise ValueError(f"registered model not found: {name} {version}")
        return json.loads(path.read_text(encoding="utf-8"))

    def latest(self, name: str) -> dict[str, Any]:
        model_dir = self.models / _safe_name(name, "model name")
        if not model_dir.is_dir():
            raise ValueError(f"registered model not found: {name}")
        versions = sorted(
            (item.name for item in model_dir.iterdir() if item.is_dir()),
            key=lambda item: int(item[1:]),
        )
        if not versions:
            raise ValueError(f"registered model has no versions: {name}")
        return self.get(name, versions[-1])

    def list(self) -> list[dict[str, Any]]:
        if not self.models.exists():
            return []
        rows = []
        for model_dir in sorted(item for item in self.models.iterdir() if item.is_dir()):
            card = self.latest(model_dir.name)
            rows.append(
                {
                    "name": card["name"],
                    "version": card["version"],
                    "base_model": card["base_model"],
                    "framework": card["framework"],
                }
            )
        return rows

    def record_benchmark(
        self, name: str, version: str, benchmark: dict[str, Any]
    ) -> dict[str, Any]:
        card = self.get(name, version)
        if not any(
            existing.get("run_id") == benchmark.get("run_id") for existing in card["benchmarks"]
        ):
            card["benchmarks"].append(benchmark)
        path = self.card_path(name, version)
        path.write_text(json.dumps(card, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return card
