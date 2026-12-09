from __future__ import annotations

import importlib
import os
import runpy
import sys

import pytest
import yaml

from secanod_api_gateway import cli
from secanod_api_gateway.app import create_app_from_env
from secanod_api_gateway.event_store import EventStoreClient
from tests.conftest import base_config_dict

APP_FACTORY = "secanod_api_gateway.app:create_app_from_env"


@pytest.fixture(autouse=True)
def clean_gateway_env(monkeypatch):
    """load_config reads os.environ; keep the developer's SECANOD_GW_* settings out of these tests."""

    for key in list(os.environ):
        if key.startswith("SECANOD_GW_"):
            monkeypatch.delenv(key)


@pytest.fixture
def config_file(tmp_path):
    def write(**changes) -> str:
        data = base_config_dict()
        data.update(changes)
        path = tmp_path / "gateway.yaml"
        path.write_text(yaml.safe_dump(data), encoding="utf-8")
        return str(path)

    return write


@pytest.fixture
def uvicorn_calls(monkeypatch):
    calls = []

    def run(app, **kwargs):
        calls.append((app, kwargs))

    monkeypatch.setattr(cli.uvicorn, "run", run)
    return calls


def test_check_config_success_exits_zero(capsys, config_file, uvicorn_calls):
    assert cli.main(["--config", config_file(), "--check-config"]) == 0
    assert capsys.readouterr().out.strip() == "configuration valid"
    assert uvicorn_calls == []


def test_check_config_accepts_committed_poc_config(capsys):
    assert cli.main(["--config", "config/poc.yaml", "--check-config"]) == 0


def test_check_config_invalid_file_exits_two_with_message(capsys, config_file, uvicorn_calls):
    exit_code = cli.main(["--config", config_file(uc="not valid"), "--check-config"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert captured.err.startswith("configuration error: invalid configuration in ")
    assert uvicorn_calls == []


def test_missing_config_file_exits_two_without_serving(capsys, tmp_path, uvicorn_calls):
    exit_code = cli.main(["--config", str(tmp_path / "missing.yaml")])
    assert exit_code == 2
    assert "cannot read configuration file" in capsys.readouterr().err
    assert uvicorn_calls == []


def test_serve_runs_uvicorn_app_factory_on_requested_address(config_file, uvicorn_calls):
    assert cli.main(["--config", config_file(), "--host", "127.0.0.2", "--port", "19130"]) == 0
    assert uvicorn_calls == [(APP_FACTORY, {"factory": True, "host": "127.0.0.2", "port": 19130})]


def test_serve_defaults_to_localhost_8000(config_file, uvicorn_calls):
    cli.main(["--config", config_file()])
    assert uvicorn_calls[0][1] == {"factory": True, "host": "127.0.0.1", "port": 8000}


def test_served_app_uses_config_file_given_on_command_line(config_file, uvicorn_calls):
    cli.main(["--config", config_file(uc="UC9")])
    [(factory_path, _)] = uvicorn_calls
    module_name, attr = factory_path.split(":")
    app = getattr(importlib.import_module(module_name), attr)()
    assert app.state.config.uc == "UC9"


def test_app_factory_loads_config_from_env(monkeypatch, config_file):
    monkeypatch.setenv("SECANOD_GW_CONFIG", config_file(uc="UC3"))
    app = create_app_from_env()
    assert app.state.config.uc == "UC3"
    assert isinstance(app.state.event_store, EventStoreClient)
    assert app.state.event_store.base_url == "http://event-store:8000"


@pytest.mark.parametrize(
    ("argv_tail", "code"),
    [(["--check-config"], 0), (["--check-config", "--port", "not-a-port"], 2)],
    ids=["valid", "bad-port"],
)
def test_python_dash_m_entry_point_exits_with_main_code(monkeypatch, capsys, config_file, argv_tail, code):
    monkeypatch.setattr(sys, "argv", ["secanod-api-gateway", "--config", config_file(), *argv_tail])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("secanod_api_gateway", run_name="__main__")
    assert excinfo.value.code == code
