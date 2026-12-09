import json

import pytest

from secanod_llm_engine.model_registry import ModelRegistry


def test_register_lists_and_reloads_model_card(tmp_path):
    artifact = tmp_path / "artifact"
    artifact.mkdir()
    (artifact / "adapter.bin").write_text("weights", encoding="utf-8")
    data = tmp_path / "train.jsonl"
    data.write_text('{"prompt":"p","response":"{}"}\n', encoding="utf-8")
    registry = ModelRegistry(tmp_path / "registry")
    card = registry.register(
        name="edge-classifier",
        artifact=artifact,
        base_model="base",
        framework="llm-finetune",
        training_data=data,
    )
    assert card["version"] == "v1"
    assert registry.latest("edge-classifier")["artifact"]["sha256"] == card["artifact"]["sha256"]
    assert registry.list() == [
        {
            "name": "edge-classifier",
            "version": "v1",
            "base_model": "base",
            "framework": "llm-finetune",
        }
    ]
    assert (
        json.loads((tmp_path / "registry/models/edge-classifier/v1/model-card.json").read_text())[
            "training"
        ]["data_class"]
        == "synthetic-or-public"
    )


def test_registry_rejects_path_escape_name(tmp_path):
    with pytest.raises(ValueError, match="model name"):
        ModelRegistry(tmp_path).register(
            name="../x",
            artifact=tmp_path,
            base_model="b",
            framework="f",
            training_data=tmp_path / "missing",
        )


def test_register_validates_inputs_before_copying(tmp_path):
    artifact = tmp_path / "artifact.bin"
    artifact.write_text("x", encoding="utf-8")
    registry = ModelRegistry(tmp_path / "registry")
    with pytest.raises(ValueError, match="training data does not exist"):
        registry.register(
            name="m",
            artifact=artifact,
            base_model="b",
            framework="f",
            training_data=tmp_path / "missing.jsonl",
        )
    assert not (tmp_path / "registry/models/m/v1").exists()


def test_record_benchmark_deduplicates_run_id(tmp_path):
    artifact = tmp_path / "artifact.bin"
    artifact.write_text("x", encoding="utf-8")
    data = tmp_path / "train.jsonl"
    data.write_text('{"prompt":"p","response":"{}"}\n', encoding="utf-8")
    registry = ModelRegistry(tmp_path / "registry")
    registry.register(
        name="m", artifact=artifact, base_model="b", framework="f", training_data=data
    )
    benchmark = {"run_id": "run-1", "accuracy": 1.0}
    registry.record_benchmark("m", "v1", benchmark)
    registry.record_benchmark("m", "v1", benchmark)
    assert registry.get("m", "v1")["benchmarks"] == [benchmark]


def test_register_empty_artifact_directory_leaves_no_orphan_version(tmp_path):
    artifact = tmp_path / "empty-artifact"
    artifact.mkdir()
    data = tmp_path / "train.jsonl"
    data.write_text('{"prompt":"p","response":"{}"}\n', encoding="utf-8")
    registry = ModelRegistry(tmp_path / "registry")
    with pytest.raises(ValueError, match="contains no files"):
        registry.register(
            name="m", artifact=artifact, base_model="b", framework="f", training_data=data
        )
    assert not (tmp_path / "registry/models/m/v1").exists()
    assert registry.list() == []


def test_register_skips_version_reserved_by_concurrent_registration(tmp_path):
    artifact = tmp_path / "artifact.bin"
    artifact.write_text("x", encoding="utf-8")
    data = tmp_path / "train.jsonl"
    data.write_text('{"prompt":"p","response":"{}"}\n', encoding="utf-8")
    reserved = tmp_path / "registry/models/m/v1"
    reserved.mkdir(parents=True)
    marker = reserved / "winner-in-progress"
    marker.write_text("occupied", encoding="utf-8")
    registry = ModelRegistry(tmp_path / "registry")
    card = registry.register(
        name="m", artifact=artifact, base_model="b", framework="f", training_data=data
    )
    assert card["version"] == "v2"
    assert marker.read_text(encoding="utf-8") == "occupied"


def test_failed_registration_never_deletes_another_version(tmp_path):
    empty = tmp_path / "empty-artifact"
    empty.mkdir()
    data = tmp_path / "train.jsonl"
    data.write_text('{"prompt":"p","response":"{}"}\n', encoding="utf-8")
    winner = tmp_path / "registry/models/m/v1"
    winner.mkdir(parents=True)
    marker = winner / "winner-in-progress"
    marker.write_text("occupied", encoding="utf-8")
    registry = ModelRegistry(tmp_path / "registry")
    with pytest.raises(ValueError, match="contains no files"):
        registry.register(
            name="m", artifact=empty, base_model="b", framework="f", training_data=data
        )
    assert marker.exists()
    assert not (tmp_path / "registry/models/m/v2").exists()


def test_concurrent_registrations_get_distinct_complete_versions(tmp_path):
    import threading

    artifact = tmp_path / "artifact.bin"
    artifact.write_text("x", encoding="utf-8")
    data = tmp_path / "train.jsonl"
    data.write_text('{"prompt":"p","response":"{}"}\n', encoding="utf-8")
    registry = ModelRegistry(tmp_path / "registry")
    cards = []

    def register():
        cards.append(
            registry.register(
                name="m", artifact=artifact, base_model="b", framework="f", training_data=data
            )
        )

    threads = [threading.Thread(target=register) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(card["version"] for card in cards) == ["v1", "v2", "v3", "v4"]
    for card in cards:
        reloaded = registry.get("m", card["version"])
        assert reloaded["artifact"]["sha256"] == card["artifact"]["sha256"]
