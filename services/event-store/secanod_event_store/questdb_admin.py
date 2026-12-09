"""Small QuestDB checkpoint command used by the chart backup scripts."""

import argparse
import json
import os
import sys
from typing import Any

from .storage import QuestDBClient, QuestDBError


def checkpoint_create(client: QuestDBClient) -> dict[str, Any]:
    return client.execute("CHECKPOINT CREATE")


def checkpoint_release(client: QuestDBClient) -> dict[str, Any]:
    return client.execute("CHECKPOINT RELEASE")


def checkpoint_status(client: QuestDBClient) -> list[dict[str, Any]]:
    return client.query("SELECT * FROM checkpoint_status()")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("checkpoint-create", "checkpoint-release", "checkpoint-status"))
    parser.add_argument("--url", default=os.getenv("QUESTDB_URL", "http://127.0.0.1:19121"))
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)

    client = QuestDBClient(args.url, timeout=args.timeout)
    try:
        if args.command == "checkpoint-create":
            result = checkpoint_create(client)
        elif args.command == "checkpoint-release":
            result = checkpoint_release(client)
        else:
            result = checkpoint_status(client)
    except QuestDBError as exc:
        print(f"questdb-admin: {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
