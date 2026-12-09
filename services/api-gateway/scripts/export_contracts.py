#!/usr/bin/env python3
"""Export the committed config schema and OpenAPI v1 draft."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from secanod_api_gateway.config import GatewayConfig, load_config
from secanod_api_gateway.service import create_app

CONFIG_SCHEMA = Path("docs/config-schema.json")
OPENAPI = Path("docs/openapi-v1.yaml")


def render() -> dict[Path, str]:
    schema = GatewayConfig.model_json_schema(mode="serialization", by_alias=True)
    config = load_config("config/poc.yaml", environ={})
    api_config = config.api.model_copy(update={"feedback": True})
    config = config.model_copy(update={"api": api_config})
    app = create_app(config, start_background=False)
    openapi = app.openapi()
    return {
        CONFIG_SCHEMA: json.dumps(schema, indent=2) + "\n",
        OPENAPI: yaml.safe_dump(openapi, sort_keys=False),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail when committed contracts are stale")
    args = parser.parse_args()
    outputs = render()
    stale = []
    for path, content in outputs.items():
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                stale.append(path)
        else:
            path.write_text(content, encoding="utf-8")
            print(f"wrote {path}")
    if stale:
        for path in stale:
            print(f"stale contract: {path} (run scripts/export_contracts.py)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
