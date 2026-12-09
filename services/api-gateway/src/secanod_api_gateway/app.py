"""FastAPI application factory."""

from __future__ import annotations

from secanod_api_gateway.config import load_config


def create_app_from_env():
    """Create the application using SECANOD_GW_CONFIG / config/poc.yaml."""

    from secanod_api_gateway.service import create_app

    return create_app(load_config())
