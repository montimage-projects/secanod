import json
import os

import pytest

from secanod_llm_engine.finetuning import (
    build_llmtune_config,
    prepare_finetune_workspace,
    read_jsonl,
)


def test_read_jsonl_rejects_missing_prompt(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text(json.dumps({"response": "{}"}) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing"):
        read_jsonl(path)


def test_read_jsonl_rejects_non_string_response(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text(
        json.dumps({"prompt": "p", "response": {"label": "x"}}) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="response must be a non-empty string"):
        read_jsonl(path)


def test_prepare_writes_llmtune_manifest(tmp_path):
    root = tmp_path / "llm-finetune"
    (root / "llmtune").mkdir(parents=True)
    data = tmp_path / "train.jsonl"
    data.write_text('{"prompt":"p","response":"{}","metadata":{"x":"é"}}\n', encoding="utf-8")
    manifest = prepare_finetune_workspace(
        train_jsonl=data, output_dir=tmp_path / "work", base_model="m", epochs=1, llmtune_root=root
    )
    assert manifest["pipeline"] == "llm-finetune"
    assert (tmp_path / "work" / "llmtune-config.yaml").exists()


def test_config_rejects_zero_epochs(tmp_path):
    with pytest.raises(ValueError, match="at least 1"):
        build_llmtune_config(
            train_jsonl="x", output_dir=tmp_path, base_model="m", epochs=0, llmtune_root=tmp_path
        )


def test_config_defaults_to_unquantized_training_for_export(tmp_path):
    data = tmp_path / "train.jsonl"
    data.write_text('{"prompt":"p","response":"{}"}\n', encoding="utf-8")
    config = build_llmtune_config(
        train_jsonl=data, output_dir=tmp_path, base_model="m", epochs=1, llmtune_root=tmp_path
    )
    assert config["training"]["fp16"] is False
    assert config["training"]["bf16"] is False
    assert "o_proj" in config["lora"]["target_modules"]
    assert config["ollama"]["quantization"] == "f16"


def _fake_successful_run(monkeypatch):
    import subprocess

    class Result:
        returncode = 0
        stdout = ""
        stderr = ""

    seen = {}

    def fake_run(command, **kwargs):
        seen["env"] = kwargs["env"]
        return Result()

    monkeypatch.setattr(subprocess, "run", fake_run)
    return seen


def test_run_llmtune_prepends_training_python_to_path(monkeypatch, tmp_path):
    from secanod_llm_engine.finetuning import run_llmtune

    seen = _fake_successful_run(monkeypatch)
    config = tmp_path / "config.yaml"
    config.write_text("x: y\n", encoding="utf-8")
    python = tmp_path / "env/bin/python"
    python.parent.mkdir(parents=True)
    python.write_text("", encoding="utf-8")
    (tmp_path / "ollama_exports/x_gguf").mkdir(parents=True)
    run_llmtune(config_path=config, llmtune_root=tmp_path, python_executable=str(python))
    assert seen["env"]["PATH"].split(os.pathsep)[0] == str(python.parent)


def test_run_llmtune_keeps_symlinked_virtualenv_python_on_path(monkeypatch, tmp_path):
    from secanod_llm_engine.finetuning import run_llmtune

    seen = _fake_successful_run(monkeypatch)
    config = tmp_path / "config.yaml"
    config.write_text("x: y\n", encoding="utf-8")
    system_python = tmp_path / "system/bin/python3.12"
    system_python.parent.mkdir(parents=True)
    system_python.write_text("", encoding="utf-8")
    venv_python = tmp_path / "venv/bin/python"
    venv_python.parent.mkdir(parents=True)
    venv_python.symlink_to(system_python)
    (tmp_path / "ollama_exports/x_gguf").mkdir(parents=True)
    run_llmtune(config_path=config, llmtune_root=tmp_path, python_executable=str(venv_python))
    assert seen["env"]["PATH"].split(os.pathsep)[0] == str(venv_python.parent)


def test_run_llmtune_fails_when_no_gguf_export_is_produced(monkeypatch, tmp_path):
    from secanod_llm_engine.finetuning import run_llmtune

    _fake_successful_run(monkeypatch)
    config = tmp_path / "config.yaml"
    config.write_text("x: y\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="no GGUF export"):
        run_llmtune(config_path=config, llmtune_root=tmp_path)


def test_run_llmtune_discovers_artifacts_in_configured_output_dir(monkeypatch, tmp_path):
    import yaml

    from secanod_llm_engine.finetuning import run_llmtune

    _fake_successful_run(monkeypatch)
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "ollama_exports/x_gguf").mkdir(parents=True)
    config = tmp_path / "config.yaml"
    config.write_text(yaml.safe_dump({"project": {"output_dir": str(elsewhere)}}), encoding="utf-8")
    result = run_llmtune(config_path=config, llmtune_root=tmp_path)
    assert result["output_dir"] == str(elsewhere)
    assert result["artifacts"]["gguf_exports"] == [str(elsewhere / "ollama_exports/x_gguf")]


def test_discover_finetune_artifacts(tmp_path):
    from secanod_llm_engine.finetuning import discover_finetune_artifacts

    merged = tmp_path / "merged_models/x_final"
    export = tmp_path / "ollama_exports/x_gguf"
    merged.mkdir(parents=True)
    export.mkdir(parents=True)
    assert discover_finetune_artifacts(tmp_path) == {
        "merged_models": [str(merged)],
        "gguf_exports": [str(export)],
    }
