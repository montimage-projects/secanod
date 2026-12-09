"""Command line entry points."""

from __future__ import annotations

import argparse
import os
import sys

import uvicorn

from secanod_api_gateway.config import ENV_PREFIX, load_config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secanod-api-gateway")
    parser.add_argument("--config", help="YAML configuration file")
    parser.add_argument("--check-config", action="store_true", help="validate configuration and exit")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)

    try:
        load_config(args.config)
    except ValueError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    if args.check_config:
        print("configuration valid")
        return 0

    if args.config is not None:
        os.environ[f"{ENV_PREFIX}CONFIG"] = args.config

    uvicorn.run(
        "secanod_api_gateway.app:create_app_from_env",
        factory=True,
        host=args.host,
        port=args.port,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
