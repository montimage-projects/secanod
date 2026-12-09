from __future__ import annotations

import os
from importlib import resources
from pathlib import Path


def repo_root() -> Path | None:
    candidate = Path(__file__).resolve().parents[2]
    if (candidate / "schemas").is_dir() and (candidate / "config").is_dir():
        return candidate
    return None


def _resource_dir(package_path: str) -> Path | None:
    try:
        node = resources.files("secanod_xai")
        for part in package_path.split("/"):
            node = node.joinpath(part)
        if node.is_dir():
            return Path(str(node))
    except (FileNotFoundError, ModuleNotFoundError, TypeError):
        return None
    return None


def schema_dir(env: dict[str, str] | None = None) -> Path:
    env = env or os.environ
    if configured := env.get("XAI_SCHEMA_DIR"):
        return Path(configured)
    if root := repo_root():
        return root / "schemas"
    if packaged := _resource_dir("contracts"):
        return packaged
    raise FileNotFoundError("cannot locate contract schemas; set XAI_SCHEMA_DIR")


def config_dir(env: dict[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    if configured := env.get("XAI_CONFIG_DIR"):
        return Path(configured)
    if root := repo_root():
        return root / "config"
    if packaged := _resource_dir("default_config"):
        return packaged
    raise FileNotFoundError("cannot locate default configuration; set XAI_CONFIG_DIR")
