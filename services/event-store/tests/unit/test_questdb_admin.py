import json

import httpx

from secanod_event_store.questdb_admin import checkpoint_create, checkpoint_release, checkpoint_status, main
from tests.unit.test_storage import mock_client


def test_checkpoint_commands_send_exact_sql():
    seen = []

    def handler(request):
        seen.append(request.url.params["query"])
        return httpx.Response(200, json={"ddl": "OK"})

    client = mock_client(handler)
    assert checkpoint_create(client) == {"ddl": "OK"}
    assert checkpoint_release(client) == {"ddl": "OK"}
    assert seen == ["CHECKPOINT CREATE", "CHECKPOINT RELEASE"]


def test_checkpoint_status_maps_rows():
    body = {"columns": [{"name": "in_progress"}], "dataset": [[True]]}
    client = mock_client(lambda request: httpx.Response(200, json=body))
    assert checkpoint_status(client) == [{"in_progress": True}]


def test_main_prints_json(capsys):
    body = {"columns": [{"name": "in_progress"}], "dataset": [[False]]}

    def handler(request):
        return httpx.Response(200, json=body)

    import secanod_event_store.questdb_admin as admin

    original = admin.QuestDBClient

    class Client:
        def __init__(self, url, timeout):
            self._client = mock_client(handler)

        def execute(self, sql):
            return self._client.execute(sql)

        def query(self, sql):
            return self._client.query(sql)

        def close(self):
            pass

    admin.QuestDBClient = Client
    try:
        assert main(["checkpoint-status", "--url", "http://questdb.test"]) == 0
    finally:
        admin.QuestDBClient = original
    assert json.loads(capsys.readouterr().out) == [{"in_progress": False}]
