"""Offline fine-tuning adapter for the external ``llm-finetune`` toolchain."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import yaml

REQUIRED_ROW_FIELDS = {"prompt", "response"}


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_jsonl(path: str | Path, *, require_response: bool = True) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    source = Path(path)
    with source.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{source}:{number}: invalid JSONL row") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{source}:{number}: JSONL row must be an object")
            missing = (
                REQUIRED_ROW_FIELDS - row.keys() if require_response else {"prompt"} - row.keys()
            )
            if missing:
                raise ValueError(f"{source}:{number}: missing {sorted(missing)}")
            if not isinstance(row["prompt"], str) or not row["prompt"].strip():
                raise ValueError(f"{source}:{number}: prompt must be a non-empty string")
            if require_response and (
                not isinstance(row["response"], str) or not row["response"].strip()
            ):
                raise ValueError(f"{source}:{number}: response must be a non-empty string")
            rows.append(row)
    if not rows:
        raise ValueError(f"{source}: no training rows found")
    return rows


def build_llmtune_config(
    *,
    train_jsonl: str | Path,
    output_dir: str | Path,
    base_model: str,
    epochs: int,
    llmtune_root: str | Path,
) -> dict[str, Any]:
    if epochs < 1:
        raise ValueError("epochs must be at least 1")
    root = Path(llmtune_root).resolve()
    rows = read_jsonl(train_jsonl)
    return {
        "project": {
            "name": "secanod-window-classifier",
            "output_dir": str(Path(output_dir).resolve()),
        },
        "data": {
            "train_file": str(Path(train_jsonl).resolve()),
            "train_split": 0.8,
            "val_split": 0.2,
            "max_seq_length": 1024,
        },
        "models": [{"name": "secanod-edge-classifier", "model_id": base_model, "enabled": True}],
        "lora": {
            "rank": 4,
            "alpha": 8,
            "dropout": 0.1,
            "target_modules": [
                "q_proj",
                "k_proj",
                "v_proj",
                "o_proj",
                "gate_proj",
                "up_proj",
                "down_proj",
            ],
        },
        "training": {
            "batch_size": 1,
            "learning_rate": 0.0002,
            "epochs": epochs,
            "warmup_steps": 1,
            "gradient_accumulation_steps": 1,
            "weight_decay": 0.01,
            "max_grad_norm": 1.0,
            "logging_steps": 1,
            "save_steps": max(10, len(rows)),
            "eval_steps": max(10, len(rows)),
            "gradient_checkpointing": False,
            "fp16": False,
            "bf16": False,
        },
        "ollama": {
            "export_format": "gguf",
            "quantization": "f16",
            "modelfile_template": str(root / "templates" / "Modelfile.template"),
        },
        "templates": {
            "task_template": "general_chat",
            "chat_template": None,
            "templates_dir": str(root / "templates"),
        },
        "technique": {"name": "sft", "backend": "pytorch"},
        "optimization": {
            "use_mps": False,
            "memory_efficient": True,
            "compile_model": False,
            "dataloader_num_workers": 0,
            "pin_memory": False,
            "prefetch_factor": 2,
        },
    }


def write_llmtune_config(config: dict[str, Any], output_dir: str | Path) -> Path:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "llmtune-config.yaml"
    path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    return path


def prepare_finetune_workspace(
    *,
    train_jsonl: str | Path,
    output_dir: str | Path,
    base_model: str,
    epochs: int,
    llmtune_root: str | Path,
) -> dict[str, Any]:
    root = Path(llmtune_root).resolve()
    if not (root / "llmtune").is_dir() and not (root / "src").is_dir():
        raise ValueError(f"llm-finetune checkout not found at {root}; pass --llmtune-root")
    config = build_llmtune_config(
        train_jsonl=train_jsonl,
        output_dir=output_dir,
        base_model=base_model,
        epochs=epochs,
        llmtune_root=root,
    )
    config_path = write_llmtune_config(config, output_dir)
    manifest = {
        "pipeline": "llm-finetune",
        "technique": "sft",
        "train_jsonl": str(Path(train_jsonl).resolve()),
        "train_sha256": sha256_file(train_jsonl),
        "config": str(config_path),
        "llmtune_root": str(root),
    }
    manifest_path = Path(output_dir) / "finetune-prepare.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest


def discover_finetune_artifacts(output_dir: str | Path) -> dict[str, list[str]]:
    root = Path(output_dir)
    return {
        "merged_models": sorted(
            str(path) for path in (root / "merged_models").glob("*_final") if path.is_dir()
        ),
        "gguf_exports": sorted(
            str(path) for path in (root / "ollama_exports").glob("*_gguf") if path.is_dir()
        ),
    }


def _configured_output_dir(config_path: Path) -> Path:
    """Project output directory declared by the llm-finetune config.

    Falls back to the config file's directory when the config cannot be parsed
    or declares no ``project.output_dir``.
    """
    try:
        data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        data = None
    if isinstance(data, dict):
        project = data.get("project")
        if isinstance(project, dict) and isinstance(project.get("output_dir"), str):
            return Path(project["output_dir"])
    return config_path.parent


def _python_bin_dir(executable: str) -> Path | None:
    """Directory holding the selected training python, without resolving symlinks.

    A virtualenv's ``bin/python`` is usually a symlink to the system interpreter;
    resolving it would prepend the system directory instead of the virtualenv, so
    nested trainer subprocesses would escape the selected environment.
    """
    if os.sep in executable or (os.altsep and os.altsep in executable):
        return Path(os.path.abspath(executable)).parent
    found = shutil.which(executable)
    return Path(found).parent if found else None


def run_llmtune(
    *, config_path: str | Path, llmtune_root: str | Path, python_executable: str | None = None
) -> dict[str, Any]:
    config_path = Path(config_path).resolve()
    root = Path(llmtune_root).resolve()
    executable = python_executable or os.environ.get("SECANOD_LLMTUNE_PYTHON") or "python3"
    command = [
        executable,
        "-m",
        "llmtune",
        "train",
        "--config",
        str(config_path),
        "--yes",
        "--export-gguf-only",
    ]
    env = os.environ.copy()
    bin_dir = _python_bin_dir(executable)
    if bin_dir is not None:
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv list, shell disabled
            command,  # nosemgrep -- operator-selected executable; fixed argv, shell disabled
            cwd=root,
            capture_output=True,
            text=True,
            timeout=7200,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("llm-finetune timed out after 7200 seconds") from exc
    log_path = config_path.parent / "llmtune.log"
    log_path.write_text(completed.stdout + completed.stderr, encoding="utf-8")

    def _log_tail() -> str:
        lines = (completed.stderr or completed.stdout).strip().splitlines()
        return lines[-1] if lines else "no output"

    if completed.returncode != 0:
        raise RuntimeError(f"llm-finetune failed with exit {completed.returncode}: {_log_tail()}")
    output_dir = _configured_output_dir(config_path)
    artifacts = discover_finetune_artifacts(output_dir)
    if not artifacts["gguf_exports"]:
        raise RuntimeError(
            "llm-finetune exited 0 but produced no GGUF export under "
            f"{output_dir}/ollama_exports; last log line: {_log_tail()}"
        )
    return {
        "command": command,
        "log": str(log_path),
        "returncode": completed.returncode,
        "output_dir": str(output_dir),
        "artifacts": artifacts,
    }
