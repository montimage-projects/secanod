import json
import re
import threading
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from secanod_event_store.contracts import parse_alert_message, parse_detection_message, parse_feedback_message
from secanod_event_store.models import BaselineWriteRequest, WindowItem
from secanod_event_store.retention import parse_retention_policy
from secanod_event_store.storage import (
    QuestDBClient,
    QuestDBError,
    QuestDBEventStore,
    floor_time,
    load_schema_statements,
    sql_string,
)

ROOT = Path(__file__).resolve().parents[2]


def mock_client(handler) -> QuestDBClient:
    client = QuestDBClient("http://questdb.test/")
    client._client.close()
    client._client = httpx.Client(base_url="http://questdb.test", transport=httpx.MockTransport(handler))
    return client


def fixture_alerts():
    messages = json.loads((ROOT / "fixtures/d1_alerts.json").read_text())
    return [parse_alert_message(message, "UC1", "internal") for message in messages]


def fixture_detection():
    message = json.loads((ROOT / "fixtures/detections.json").read_text())[0]
    return parse_detection_message(message, "internal")


def alert_row(alert):
    return {
        "ts": alert.timestamp.isoformat().replace("+00:00", "Z"),
        "stix_id": alert.stix_id,
        "rule_id": alert.rule_id,
        "priority": alert.priority,
        "src": alert.src,
        "dst": alert.dst,
        "uc": alert.uc,
        "data_class": alert.data_class,
        "payload": json.dumps(alert.bundle),
    }


def envelope_timestamp_alert(
    timestamp=datetime(2027, 1, 10, 11, 0, tzinfo=UTC),
    stix_id="bundle--envelope-only-alert",
):
    """Synthetic alert whose timestamp can come only from the transport envelope."""
    alert = fixture_alerts()[0]
    bundle = deepcopy(alert.bundle)
    for obj in bundle["objects"]:
        if obj.get("type") in {"observed-data", "x-attack-type"}:
            obj.pop("first_observed", None)
            obj.pop("created", None)
    return alert.model_copy(update={"bundle": bundle, "timestamp": timestamp, "stix_id": stix_id})


def alert_id_lookups(sql):
    return [
        statement
        for statement in sql.statements
        if statement.startswith("SELECT DISTINCT stix_id FROM alerts WHERE stix_id IN")
    ]


class ScriptedSQL:
    """Fake QuestDBClient: records SQL and answers queries from a callable."""

    def __init__(self, answer=None):
        self.statements = []
        self.executed = []
        self.answer = answer or (lambda sql: [])
        self.closed = False
        self.visibility_queries = []
        self.baseline_visible_after = 1
        self.feedback_visibility_queries = []
        self.feedback_visible_after = 1
        self.ilp_writes = []
        self.events = []

    def query(self, sql):
        self.events.append(("query", sql))
        if sql.startswith("SELECT 1 FROM feedback"):
            self.feedback_visibility_queries.append(sql)
            if len(self.feedback_visibility_queries) >= self.feedback_visible_after:
                return [{"n": 1}]
            return []
        if sql.startswith("SELECT 1 FROM baselines"):
            self.visibility_queries.append(sql)
            if len(self.visibility_queries) >= self.baseline_visible_after:
                return [{"n": 1}]
            return []
        self.statements.append(sql)
        return self.answer(sql)

    def execute(self, sql):
        self.events.append(("execute", sql))
        self.executed.append(sql)
        return {}

    def write_ilp(self, payload):
        self.events.append(("write_ilp", payload))
        self.ilp_writes.append(payload)

    def ping(self):
        return True

    def close(self):
        self.closed = True


def store_with(answer=None, schema_file=ROOT / "schemas/tables.sql"):
    sql = ScriptedSQL(answer)
    return QuestDBEventStore(sql, schema_file), sql


# --- QuestDBClient -------------------------------------------------------


def test_execute_returns_body_and_sends_query_param():
    seen = {}

    def handler(request):
        seen["query"] = request.url.params["query"]
        seen["path"] = request.url.path
        return httpx.Response(200, json={"columns": [], "dataset": []})

    assert mock_client(handler).execute("SELECT 1") == {"columns": [], "dataset": []}
    assert seen == {"query": "SELECT 1", "path": "/exec"}


def test_execute_wraps_transport_errors():
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(QuestDBError, match="request failed"):
        mock_client(handler).execute("SELECT 1")


def test_execute_rejects_http_error_status():
    client = mock_client(lambda request: httpx.Response(500, text="boom"))
    with pytest.raises(QuestDBError, match="HTTP 500: boom"):
        client.execute("SELECT 1")


def test_execute_rejects_non_json_body():
    client = mock_client(lambda request: httpx.Response(200, text="not json"))
    with pytest.raises(QuestDBError, match="non-JSON"):
        client.execute("SELECT 1")


def test_execute_rejects_sql_error_body():
    client = mock_client(lambda request: httpx.Response(200, json={"error": "table does not exist"}))
    with pytest.raises(QuestDBError, match="SQL error: table does not exist"):
        client.execute("SELECT * FROM nope")


def test_query_maps_columns_to_rows():
    body = {"columns": [{"name": "a"}, {"name": "b"}], "dataset": [[1, "x"], [2, "y"]]}
    client = mock_client(lambda request: httpx.Response(200, json=body))
    assert client.query("SELECT a, b FROM t") == [{"a": 1, "b": "x"}, {"a": 2, "b": "y"}]


def test_query_without_dataset_is_empty():
    client = mock_client(lambda request: httpx.Response(200, json={"ddl": "OK"}))
    assert client.query("CREATE TABLE t (a INT)") == []


def test_ping_reports_backend_state():
    assert mock_client(lambda request: httpx.Response(200, json={})).ping() is True
    assert mock_client(lambda request: httpx.Response(503, text="down")).ping() is False


def test_write_ilp_posts_text_lines_to_write_endpoint():
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        seen["content"] = request.content
        seen["content_type"] = request.headers["content-type"]
        return httpx.Response(204)

    mock_client(handler).write_ilp('alerts,uc=UC1 payload="{}" 123\n')
    assert seen["path"] == "/write"
    assert seen["content"] == b'alerts,uc=UC1 payload="{}" 123\n'
    assert seen["content_type"].startswith("text/plain")


def test_write_ilp_wraps_transport_errors():
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(QuestDBError, match="ILP request failed"):
        mock_client(handler).write_ilp('alerts payload="{}"\n')


def test_write_ilp_rejects_http_error_status():
    client = mock_client(lambda request: httpx.Response(400, text="bad line"))
    with pytest.raises(QuestDBError, match="ILP HTTP 400: bad line"):
        client.write_ilp("not-line-protocol\n")


# --- helpers -------------------------------------------------------------


def test_sql_string_quotes_escapes_and_handles_null():
    assert sql_string(None) == "null"
    assert sql_string("o'brien") == "'o''brien'"
    assert sql_string("x' OR '1'='1") == "'x'' OR ''1''=''1'"


def test_load_schema_statements_drops_comments_and_empty_statements(tmp_path):
    ddl = tmp_path / "schema.sql"
    ddl.write_text("-- header\nCREATE TABLE a (x INT);\n  -- note\n;\nCREATE TABLE b (y INT);\n")
    assert load_schema_statements(ddl) == ["CREATE TABLE a (x INT)", "CREATE TABLE b (y INT)"]


def test_init_schema_executes_every_ddl_statement():
    store, sql = store_with()
    store.init_schema()
    expected = load_schema_statements(ROOT / "schemas/tables.sql")
    assert expected
    assert sql.executed == expected


def test_alerts_schema_enables_native_deduplication_for_new_and_existing_tables():
    statements = load_schema_statements(ROOT / "schemas/tables.sql")
    create_alerts = next(
        statement for statement in statements if statement.startswith("CREATE TABLE IF NOT EXISTS alerts")
    )
    assert "PARTITION BY DAY WAL" in create_alerts
    assert "DEDUP UPSERT KEYS(ts, stix_id)" in create_alerts
    assert "ALTER TABLE alerts DEDUP ENABLE UPSERT KEYS(ts, stix_id)" in statements


def test_healthy_and_close_delegate_to_client():
    store, sql = store_with()
    assert store.healthy() is True
    store.close()
    assert sql.closed is True


@pytest.mark.parametrize(
    ("bucket", "expected"),
    [
        ("minute", datetime(2027, 1, 10, 10, 7, tzinfo=UTC)),
        ("hour", datetime(2027, 1, 10, 10, 0, tzinfo=UTC)),
        ("day", datetime(2027, 1, 10, 0, 0, tzinfo=UTC)),
    ],
)
def test_floor_time_buckets(bucket, expected):
    assert floor_time(datetime(2027, 1, 10, 10, 7, 33, 120, tzinfo=UTC), bucket) == expected


def test_floor_time_rejects_unknown_bucket():
    with pytest.raises(ValueError, match="unsupported bucket"):
        floor_time(datetime(2027, 1, 10, tzinfo=UTC), "week")


# --- idempotent inserts --------------------------------------------------


def test_insert_alert_writes_once_then_uses_cache():
    store, sql = store_with(lambda q: [{"n": 0}])
    alert = fixture_alerts()[0]
    assert store.insert_alert_if_absent(alert) is True
    assert len(sql.executed) == 1
    assert sql.executed[0].lstrip().startswith("INSERT INTO alerts")
    assert sql_string(alert.stix_id) in sql.executed[0]
    queries_before = len(sql.statements)
    assert store.insert_alert_if_absent(alert) is False
    assert len(sql.executed) == 1
    assert len(sql.statements) == queries_before


def test_insert_alert_skips_ids_already_in_questdb():
    store, sql = store_with(lambda q: [{"n": 1}])
    assert store.insert_alert_if_absent(fixture_alerts()[0]) is False
    assert sql.executed == []


def test_insert_alert_treats_null_count_as_absent():
    store, sql = store_with(lambda q: [{"n": None}])
    assert store.insert_alert_if_absent(fixture_alerts()[0]) is True


def test_insert_detection_writes_once_then_uses_cache():
    store, sql = store_with(lambda q: [])
    detection = fixture_detection()
    assert store.insert_detection_if_absent(detection) is True
    assert sql.executed[0].lstrip().startswith("INSERT INTO detections")
    assert store.insert_detection_if_absent(detection) is False
    assert len(sql.executed) == 1


def test_insert_detection_skips_event_ids_already_in_questdb():
    store, sql = store_with(lambda q: [{"n": 2}])
    assert store.insert_detection_if_absent(fixture_detection()) is False
    assert sql.executed == []


# --- batched flood insert (issue #31) -------------------------------------


def test_insert_alerts_batch_writes_ilp_lines_without_read_before_write():
    from secanod_event_store.storage import ALERT_BATCH_SIZE

    store, sql = store_with()
    messages = json.loads((ROOT / "fixtures/d1_alerts.json").read_text())
    # Clone fixture alerts so stix ids are unique across a synthetic flood.
    alerts = []
    for index in range(ALERT_BATCH_SIZE * 2 + 7):
        source = parse_alert_message(messages[index % len(messages)], "UC1", "internal")
        alerts.append(source.model_copy(update={"stix_id": f"batched--{index}"}))
    inserted, duplicates = store.insert_alerts_batch(alerts)
    assert (inserted, duplicates) == (len(alerts), 0)
    # Native QuestDB deduplication replaces the read-before-write lookup: no
    # SELECT is issued on the flood write path, not even a batched one.
    assert sql.statements == []
    assert len(sql.ilp_writes) == 3
    assert not any(statement.lstrip().startswith("INSERT INTO alerts") for statement in sql.executed)
    lines = [line for payload in sql.ilp_writes for line in payload.splitlines()]
    assert len(lines) == len(alerts)
    assert all(line.startswith("alerts,stix_id=") for line in lines)
    for alert in alerts:
        assert sum(line.startswith(f"alerts,stix_id={alert.stix_id},") for line in lines) == 1


def test_insert_alerts_batch_uses_one_ilp_write_per_bounded_chunk():
    from secanod_event_store.storage import ALERT_BATCH_SIZE

    store, sql = store_with()
    messages = json.loads((ROOT / "fixtures/d1_alerts.json").read_text())
    alerts = []
    for index in range(ALERT_BATCH_SIZE):
        source = parse_alert_message(messages[index % len(messages)], "UC1", "internal")
        alerts.append(source.model_copy(update={"stix_id": f"chunked--{index}"}))
    inserted, duplicates = store.insert_alerts_batch(alerts)
    assert (inserted, duplicates) == (ALERT_BATCH_SIZE, 0)
    assert len(sql.ilp_writes) == 1
    lines = sql.ilp_writes[0].splitlines()
    assert len(lines) == ALERT_BATCH_SIZE
    assert all(" payload=" in line for line in lines)
    assert all(line.rsplit(" ", 1)[-1].isdigit() for line in lines)


def test_insert_alerts_batch_writes_independent_chunks_concurrently(monkeypatch):
    import secanod_event_store.storage as storage
    from secanod_event_store.storage import ALERT_BATCH_SIZE

    class BarrierSQL(ScriptedSQL):
        def __init__(self):
            super().__init__()
            self.barrier = threading.Barrier(2)

        def write_ilp(self, payload):
            self.barrier.wait(timeout=2)
            return super().write_ilp(payload)

    monkeypatch.setattr(storage, "ALERT_BATCH_WRITE_WORKERS", 2)
    sql = BarrierSQL()
    store = QuestDBEventStore(sql, ROOT / "schemas/tables.sql")
    messages = json.loads((ROOT / "fixtures/d1_alerts.json").read_text())
    alerts = []
    for index in range(ALERT_BATCH_SIZE + 1):
        source = parse_alert_message(messages[index % len(messages)], "UC1", "internal")
        alerts.append(source.model_copy(update={"stix_id": f"concurrent--{index}"}))

    assert store.insert_alerts_batch(alerts) == (len(alerts), 0)
    assert len(sql.ilp_writes) == 2


def test_insert_alerts_batch_escapes_ilp_symbols_and_payload_text():
    store, sql = store_with()
    alert = fixture_alerts()[0].model_copy(
        update={
            "stix_id": "bundle--unusual id,with=escapes\\",
            "rule_id": "rule 4,x=\\",
            "priority": "high priority",
            "bundle": {"description": 'quotes "double" backslash \\ unicode é'},
        }
    )
    inserted, duplicates = store.insert_alerts_batch([alert])
    assert (inserted, duplicates) == (1, 0)
    line = sql.ilp_writes[0].splitlines()[0]
    assert "stix_id=bundle--unusual\\ id\\,with\\=escapes\\\\" in line
    assert "rule_id=rule\\ 4\\,x\\=\\\\" in line
    assert "priority=high\\ priority" in line
    assert "unicode é" in line
    assert "backslash" in line


def test_insert_alerts_batch_dedups_in_batch_and_from_cache():
    store, sql = store_with()
    alert = fixture_alerts()[0]
    inserted, duplicates = store.insert_alerts_batch([alert, alert, alert])
    assert (inserted, duplicates) == (1, 2)
    assert sql.statements == []
    assert len(sql.ilp_writes) == 1
    inserted, duplicates = store.insert_alerts_batch([alert])
    assert (inserted, duplicates) == (0, 1)
    assert sql.statements == []
    assert len(sql.ilp_writes) == 1


def test_insert_alerts_batch_retry_does_not_reinsert_successful_ilp_writes():
    from secanod_event_store.storage import ALERT_BATCH_SIZE

    class PartialFailSQL(ScriptedSQL):
        def __init__(self):
            super().__init__()
            self.failed_once = False
            self.successful_writes = []

        def write_ilp(self, payload):
            if not self.failed_once and len(self.successful_writes) == 1:
                self.failed_once = True
                raise QuestDBError("transient failure after first write committed")
            self.successful_writes.append(payload)
            return super().write_ilp(payload)

    sql = PartialFailSQL()
    store = QuestDBEventStore(sql, ROOT / "schemas/tables.sql")
    messages = json.loads((ROOT / "fixtures/d1_alerts.json").read_text())
    alerts = []
    for index in range(ALERT_BATCH_SIZE + 10):
        source = parse_alert_message(messages[index % len(messages)], "UC1", "internal")
        alerts.append(source.model_copy(update={"stix_id": f"partial--{index}"}))
    with pytest.raises(QuestDBError, match="transient failure"):
        store.insert_alerts_batch(alerts)
    inserted, duplicates = store.insert_alerts_batch(alerts)
    assert inserted + duplicates == len(alerts)
    for alert in alerts:
        assert (
            sum(
                line.startswith(f"alerts,stix_id={alert.stix_id},")
                for payload in sql.successful_writes
                for line in payload.splitlines()
            )
            == 1
        )


def test_insert_alerts_batch_relies_on_native_dedup_without_querying_questdb():
    alert = fixture_alerts()[0]

    def fail_on_read(query):
        raise AssertionError(f"deterministic flood ingest must not read before writing: {query}")

    store, sql = store_with(fail_on_read)
    assert store.insert_alerts_batch([alert]) == (1, 0)
    assert sql.statements == []
    assert len(sql.ilp_writes) == 1


def test_alert_id_lookup_statements_are_bounded_without_per_alert_queries():
    from secanod_event_store.storage import _alert_id_lookup_statements, _encoded_query_length

    stix_ids = [f"bundle--lookup-bound-{index:02d}-{'x' * 30}" for index in range(20)]
    statements = _alert_id_lookup_statements(stix_ids, max_query_length=300)

    assert 1 < len(statements) < len(stix_ids)
    assert all(_encoded_query_length(statement) <= 300 for statement in statements)
    assert sum(statement.count("bundle--lookup-bound-") for statement in statements) == len(stix_ids)


def test_insert_alerts_batch_batches_envelope_timestamp_id_lookup_before_any_write():
    store, sql = store_with()
    alerts = [envelope_timestamp_alert(stix_id=f"bundle--envelope-lookup-{index}") for index in range(3)]

    inserted, duplicates = store.insert_alerts_batch(alerts)

    assert (inserted, duplicates) == (3, 0)
    lookups = alert_id_lookups(sql)
    assert len(lookups) == 1
    assert len(lookups) < len(alerts)
    for alert in alerts:
        assert sql_string(alert.stix_id) in lookups[0]
    # The whole narrow-class lookup is complete before the first write, even
    # though the write itself is batched separately afterwards.
    assert [kind for kind, _ in sql.events] == ["query", "write_ilp"]


def test_insert_alerts_batch_lookup_covers_only_envelope_timestamp_ids():
    store, sql = store_with()
    deterministic = fixture_alerts()[0].model_copy(update={"stix_id": "bundle--deterministic-no-lookup"})
    narrow = envelope_timestamp_alert(stix_id="bundle--envelope-needs-lookup")

    assert store.insert_alerts_batch([deterministic, narrow]) == (2, 0)

    lookups = alert_id_lookups(sql)
    assert len(lookups) == 1
    assert sql_string(narrow.stix_id) in lookups[0]
    assert sql_string(deterministic.stix_id) not in lookups[0]


def test_insert_alerts_batch_envelope_timestamp_republish_is_duplicate_after_restart():
    first_timestamp = datetime(2027, 1, 10, 11, 0, tzinfo=UTC)
    second_timestamp = datetime(2027, 1, 10, 12, 0, tzinfo=UTC)
    sql = ScriptedSQL()
    store = QuestDBEventStore(sql, ROOT / "schemas/tables.sql")
    first = envelope_timestamp_alert(timestamp=first_timestamp)
    assert store.insert_alerts_batch([first]) == (1, 0)
    assert len(sql.ilp_writes) == 1

    # A restarted worker has an empty process-local cache. The database fake
    # now reports the first row as present, as QuestDB would after the first write.
    sql.answer = lambda query: [{"stix_id": first.stix_id}]
    sql.statements.clear()
    sql.events.clear()
    writes_before = len(sql.ilp_writes)
    restarted_store = QuestDBEventStore(sql, ROOT / "schemas/tables.sql")
    republished = first.model_copy(update={"timestamp": second_timestamp})

    assert restarted_store.insert_alerts_batch([republished]) == (0, 1)
    assert len(alert_id_lookups(sql)) == 1
    assert len(sql.ilp_writes) == writes_before
    assert not any(statement.lstrip().startswith("INSERT INTO alerts") for statement in sql.executed)
    assert [kind for kind, _ in sql.events] == ["query"]


def test_insert_alerts_batch_tracks_duplicate_ids_across_chunk_boundary_before_write():
    from secanod_event_store.storage import ALERT_BATCH_SIZE

    store, sql = store_with()
    first = envelope_timestamp_alert(stix_id="bundle--boundary-duplicate")
    alerts = [first]
    for index in range(1, ALERT_BATCH_SIZE):
        alerts.append(envelope_timestamp_alert(stix_id=f"bundle--boundary-{index}"))
    # This duplicate is input position 501: without whole-batch id tracking it
    # would enter the second 500-row write chunk instead of being counted.
    alerts.append(first.model_copy(update={"timestamp": datetime(2027, 1, 10, 12, 0, tzinfo=UTC)}))

    inserted, duplicates = store.insert_alerts_batch(alerts)

    assert (inserted, duplicates) == (ALERT_BATCH_SIZE, 1)
    assert len(sql.ilp_writes) == 1
    lines = [line for payload in sql.ilp_writes for line in payload.splitlines()]
    assert len(lines) == ALERT_BATCH_SIZE
    assert sum(line.startswith("alerts,stix_id=bundle--boundary-duplicate,") for line in lines) == 1
    lookups = alert_id_lookups(sql)
    assert lookups
    first_write = next(index for index, (kind, _) in enumerate(sql.events) if kind == "write_ilp")
    assert {kind for kind, _ in sql.events[:first_write]} == {"query"}


def test_insert_alerts_batch_rejects_oversized_encoded_row():
    from secanod_event_store.models import ContractError

    store, sql = store_with()
    alert = fixture_alerts()[0].model_copy(update={"bundle": {"description": "é" * 20_000}})
    with pytest.raises(ContractError, match="encoded QuestDB insert size"):
        store.insert_alerts_batch([alert])
    assert sql.ilp_writes == []


def test_insert_alerts_batch_rejects_invalid_data_class():
    from secanod_event_store.models import ContractError

    store, sql = store_with()
    alert = fixture_alerts()[0].model_copy(update={"data_class": "top-secret"})
    with pytest.raises(ContractError):
        store.insert_alerts_batch([alert])
    assert sql.ilp_writes == []


def test_insert_alerts_batch_persists_control_character_symbols_through_sql():
    # Contract-valid string fields may contain escaped control characters. They
    # cannot be represented in ILP symbols, so exactly those alerts use SQL.
    for field in ("rule_id", "uc", "stix_id", "priority", "src", "dst"):
        store, sql = store_with()
        control_text = (
            "bundle--control\n\x01\x7f" if field == "stix_id" else "valid-prefix\ncontrol\x01end\x7f"
        )
        alert = fixture_alerts()[0].model_copy(update={field: control_text})
        inserted, duplicates = store.insert_alerts_batch([alert])
        assert (inserted, duplicates) == (1, 0)
        assert sql.ilp_writes == []
        assert len(sql.executed) == 1
        statement = sql.executed[0]
        assert statement.lstrip().startswith("INSERT INTO alerts")
        assert sql_string(control_text) in statement
        assert control_text in statement
        assert sql.statements == []


def test_insert_alerts_batch_keeps_control_characters_in_payload_on_ilp():
    store, sql = store_with()
    alert = fixture_alerts()[0].model_copy(
        update={"bundle": {"description": "line one\nline two with control\x01and del\x7f"}}
    )
    inserted, duplicates = store.insert_alerts_batch([alert])
    assert (inserted, duplicates) == (1, 0)
    assert len(sql.ilp_writes) == 1
    assert len(sql.ilp_writes[0].splitlines()) == 1
    assert not any(statement.lstrip().startswith("INSERT INTO alerts") for statement in sql.executed)


def test_insert_alerts_batch_mixed_paths_preserve_counts_duplicates_without_lookup():
    store, sql = store_with()
    base = fixture_alerts()[0]
    ordinary_one = base.model_copy(update={"stix_id": "bundle--mixed-ordinary-1"})
    ordinary_two = base.model_copy(update={"stix_id": "bundle--mixed-ordinary-2"})
    fallback_one = base.model_copy(update={"stix_id": "bundle--mixed-fallback-1", "rule_id": "rule\none"})
    fallback_two = base.model_copy(update={"stix_id": "bundle--mixed-fallback-2", "uc": "UC\x7f1"})
    alerts = [ordinary_one, fallback_one, ordinary_two, fallback_two, fallback_one]

    inserted, duplicates = store.insert_alerts_batch(alerts)

    assert (inserted, duplicates) == (4, 1)
    assert sql.statements == []
    assert len(sql.ilp_writes) == 1
    ilp_lines = sql.ilp_writes[0].splitlines()
    assert len(ilp_lines) == 2
    assert any(line.startswith("alerts,stix_id=bundle--mixed-ordinary-1,") for line in ilp_lines)
    assert any(line.startswith("alerts,stix_id=bundle--mixed-ordinary-2,") for line in ilp_lines)
    assert len(sql.executed) == 1
    statement = sql.executed[0]
    assert statement.lstrip().startswith("INSERT INTO alerts")
    assert statement.count("(cast(") == 2
    assert sql_string(fallback_one.rule_id) in statement
    assert sql_string(fallback_two.uc) in statement
    assert sql_string(fallback_one.stix_id) in statement
    assert sql_string(fallback_two.stix_id) in statement


def test_insert_alerts_batch_writes_microsecond_timestamps():
    store, sql = store_with()
    alert = fixture_alerts()[0].model_copy(update={"timestamp": datetime(2027, 1, 10, 10, 0, 0, tzinfo=UTC)})
    inserted, duplicates = store.insert_alerts_batch([alert])
    assert (inserted, duplicates) == (1, 0)
    line = sql.ilp_writes[0].splitlines()[0]
    assert line.endswith(" 1799575200000000")


def test_insert_alerts_batch_represents_timestamps_outside_nanosecond_range():
    # Regression for the review of issue #31: the contract accepts ISO
    # timestamps beyond the signed-nanosecond range (notably after 2262).
    # Microsecond line timestamps keep every Python datetime inside the
    # signed 64-bit microsecond range QuestDB stores natively, so the write
    # succeeds instead of being rejected by the server on every retry.
    store, sql = store_with()
    base = fixture_alerts()[0]
    alerts = [
        base.model_copy(
            update={
                "stix_id": "bundle--far-future",
                "timestamp": datetime(2300, 5, 6, 7, 8, 9, 123456, tzinfo=UTC),
            }
        ),
        base.model_copy(
            update={
                "stix_id": "bundle--epoch-zero",
                "timestamp": datetime(1970, 1, 1, 0, 0, 0, tzinfo=UTC),
            }
        ),
    ]
    inserted, duplicates = store.insert_alerts_batch(alerts)
    assert (inserted, duplicates) == (2, 0)
    lines = sql.ilp_writes[0].splitlines()
    assert len(lines) == 2
    by_id = {line.split(",", 2)[1].split("=", 1)[1]: line for line in lines}
    assert by_id["bundle--far-future"].endswith(" 10424617689123456")
    assert by_id["bundle--epoch-zero"].endswith(" 0")


def test_insert_alerts_batch_rejects_pre_epoch_timestamps():
    # QuestDB refuses designated timestamps before 1970-01-01 on ILP and SQL
    # writes alike, so a pre-epoch alert can never be stored; the batch path
    # must reject it as invalid instead of retrying the server error forever.
    from secanod_event_store.models import ContractError

    store, sql = store_with()
    for timestamp in (
        datetime(1969, 12, 31, 23, 59, 59, 999999, tzinfo=UTC),
        datetime(1670, 1, 1, 0, 0, 0, tzinfo=UTC),
    ):
        alert = fixture_alerts()[0].model_copy(update={"timestamp": timestamp})
        with pytest.raises(ContractError, match="before 1970-01-01"):
            store.insert_alerts_batch([alert])
    assert sql.ilp_writes == []
    assert sql.statements == []


def test_write_ilp_pins_microsecond_precision():
    seen = {}

    def handler(request):
        seen["precision"] = request.url.params.get("precision")
        return httpx.Response(204)

    mock_client(handler).write_ilp('alerts,uc=UC1 payload="{}" 1799575200000000\n')
    assert seen["precision"] == "us"


# --- windows -------------------------------------------------------------


def window(signal="netflow", start="2027-01-10T10:00:00Z", events=3):
    return WindowItem(
        signal=signal, windowStart=start, windowEnd="2027-01-10T10:05:00Z", features={"events": events}
    )


def test_put_windows_inserts_new_and_updates_existing():
    def answer(q):
        return [{"n": 1 if "'netflow'" in q else 0}]

    store, sql = store_with(answer)
    written = store.put_windows(
        "192.0.2.20", [window("netflow"), window("dns")], uc="UC1", data_class="internal"
    )
    assert written == 2
    assert sql.executed[0].lstrip().startswith("UPDATE windows")
    assert sql.executed[1].lstrip().startswith("INSERT INTO windows")


def test_get_windows_keeps_latest_per_signal_sorted_and_filters_uc():
    rows = [
        {
            "signal": "netflow",
            "ts": "2027-01-10T10:00:00Z",
            "window_end": "2027-01-10T10:05:00Z",
            "features": '{"events":1}',
            "event_id": None,
            "uc": "UC1",
            "data_class": "internal",
        },
        {
            "signal": "dns",
            "ts": "2027-01-10T10:00:00Z",
            "window_end": "2027-01-10T10:05:00Z",
            "features": '{"events":7}',
            "event_id": "e1",
            "uc": "UC1",
            "data_class": "internal",
        },
        {
            "signal": "netflow",
            "ts": "2027-01-10T10:05:00Z",
            "window_end": "2027-01-10T10:10:00Z",
            "features": '{"events":2}',
            "event_id": None,
            "uc": "UC1",
            "data_class": "internal",
        },
    ]
    store, sql = store_with(lambda q: rows)
    items = store.get_windows("192.0.2.20", uc="UC1")
    assert [item.signal for item in items] == ["dns", "netflow"]
    assert items[1].features == {"events": 2}
    assert "uc = 'UC1'" in sql.statements[0]
    store.get_windows("192.0.2.20")
    assert "uc =" not in sql.statements[1]


# --- baselines -------------------------------------------------------------


def baseline_write(**overrides):
    values = {
        "status": "training",
        "versionTime": datetime(2027, 1, 10, 10, 0, tzinfo=UTC),
        "parameters": {
            "lifecycle": {"initialTrainingPeriodSeconds": 300},
            "model": {"mean": 10},
        },
        "rareEvents": [{"kind": "maintenance", "label": "synthetic-maintenance"}],
    }
    values.update(overrides)
    return BaselineWriteRequest(**values)


def baseline_row(entity="192.0.2.20", signal="netflow", uc="UC1", version=1, status="training"):
    return {
        "ts": "2027-01-10T10:00:00Z",
        "entity": entity,
        "signal": signal,
        "uc": uc,
        "data_class": "internal",
        "version": version,
        "status": status,
        "parameters": '{"lifecycle":{"initialTrainingPeriodSeconds":300},"model":{"mean":10}}',
        "rare_events": '[{"kind":"maintenance","label":"synthetic-maintenance"}]',
    }


def baseline_lineage_answer(
    version=2,
    rare_events="[]",
    data_class="internal",
    ts="2027-01-10T10:00:00Z",
):
    def answer(query):
        if "rare_events" in query:
            return [
                {
                    "version": version,
                    "rare_events": rare_events,
                    "data_class": data_class,
                    "ts": ts,
                }
            ]
        return []

    return answer


def class_specific_baseline_retention_policy():
    return parse_retention_policy(
        json.dumps(
            [
                {"table": "baselines", "dataClass": "public", "ttlSeconds": 60},
                {"table": "baselines", "dataClass": "internal", "ttlSeconds": 3600},
            ]
        )
    )


def test_put_baseline_allocates_first_version_and_writes_append_only_row():
    store, sql = store_with(lambda q: [])
    record = store.put_baseline("192.0.2.20", "netflow", baseline_write(), uc="UC1", data_class="internal")
    assert record.version == 1
    assert record.rare_events == [{"kind": "maintenance", "label": "synthetic-maintenance"}]
    assert len(sql.executed) == 1
    insert = sql.executed[0]
    assert insert.lstrip().startswith("INSERT INTO baselines")
    assert len(sql.statements) == 1
    query = sql.statements[0]
    assert "ORDER BY version DESC LIMIT 1" in query
    assert "entity = '192.0.2.20'" in query
    assert "signal = 'netflow'" in query
    assert "uc = 'UC1'" in query
    assert "'training'" in insert
    assert "initialTrainingPeriodSeconds" in insert


def test_put_baseline_allocates_next_version_and_carries_forward_rare_events():
    store, sql = store_with(baseline_lineage_answer(rare_events='[{"kind":"maintenance","label":"kept"}]'))
    update = baseline_write(status="active", versionTime=datetime(2027, 1, 24, 10, 0, tzinfo=UTC))
    update.rare_events = None
    record = store.put_baseline("e1", "netflow", update, uc="UC1", data_class="internal")
    assert record.version == 3
    assert record.status == "active"
    assert record.rare_events == [{"kind": "maintenance", "label": "kept"}]
    kept_json = json.dumps([{"kind": "maintenance", "label": "kept"}], sort_keys=True, separators=(",", ":"))
    assert sql_string(kept_json) in sql.executed[0]


def test_put_baseline_waits_until_insert_is_read_visible():
    store, sql = store_with(lambda q: [])
    sql.baseline_visible_after = 3

    record = store.put_baseline("e1", "netflow", baseline_write(), uc="UC1", data_class="internal")

    assert record.version == 1
    assert len(sql.visibility_queries) == 3
    assert "version = 1" in sql.visibility_queries[-1]


def test_put_baseline_fails_loudly_when_insert_stays_invisible():
    sql = ScriptedSQL(lambda q: [])
    sql.baseline_visible_after = 999
    store = QuestDBEventStore(sql, ROOT / "schemas/tables.sql", baseline_visibility_timeout_seconds=0.01)

    with pytest.raises(QuestDBError, match="not read-visible"):
        store.put_baseline("e1", "netflow", baseline_write(), uc="UC1", data_class="internal")


def test_put_baseline_keeps_lineage_when_questdb_insert_visibility_lags():
    store, _sql = store_with(lambda q: [])
    first = baseline_write()
    first_record = store.put_baseline("e1", "netflow", first, uc="UC1", data_class="internal")
    update = baseline_write(status="active", versionTime=datetime(2027, 1, 24, 10, 0, tzinfo=UTC))
    update.rare_events = None
    second_record = store.put_baseline("e1", "netflow", update, uc="UC1", data_class="internal")
    assert first_record.version == 1
    assert second_record.version == 2
    assert second_record.rare_events == first_record.rare_events


@pytest.mark.parametrize("source_data_class", ["sensitive", "restricted"])
def test_put_baseline_rejects_hidden_lineage_for_export_visible_carry_forward(source_data_class):
    hidden = json.dumps([{"kind": "maintenance", "label": "hidden"}], separators=(",", ":"))
    store, sql = store_with(baseline_lineage_answer(data_class=source_data_class, rare_events=hidden))
    update = baseline_write(status="active", rareEvents=None)

    with pytest.raises(ValueError, match="hidden baseline rare events"):
        store.put_baseline("e1", "netflow", update, uc="UC1", data_class="internal")

    assert sql.executed == []


def test_put_baseline_cached_sensitive_lineage_is_not_carried_but_explicit_replacement_is_allowed():
    store, sql = store_with(lambda q: [])
    first = baseline_write()
    first_record = store.put_baseline("e1", "netflow", first, uc="UC1", data_class="sensitive")
    assert first_record.version == 1

    update = baseline_write(
        status="active",
        versionTime=datetime(2027, 1, 24, 10, 0, tzinfo=UTC),
        rareEvents=None,
    )
    with pytest.raises(ValueError, match="hidden baseline rare events"):
        store.put_baseline("e1", "netflow", update, uc="UC1", data_class="internal")
    assert len(sql.executed) == 1

    replacement_event = {"kind": "maintenance", "label": "writer-replacement"}
    replacement = baseline_write(
        status="active",
        versionTime=datetime(2027, 1, 24, 10, 0, tzinfo=UTC),
        rareEvents=[replacement_event],
    )
    replacement_record = store.put_baseline("e1", "netflow", replacement, uc="UC1", data_class="internal")
    assert replacement_record.version == 2
    assert replacement_record.rare_events == [replacement_event]
    assert len(sql.executed) == 2


def test_put_baseline_expired_cache_lineage_is_not_resurrected_and_version_is_monotonic():
    now = [datetime(2027, 1, 10, 10, 0, tzinfo=UTC)]
    sql = ScriptedSQL(lambda q: [])
    store = QuestDBEventStore(
        sql,
        ROOT / "schemas/tables.sql",
        parse_retention_policy('[{"table":"baselines","ttlSeconds":60}]'),
        clock=lambda: now[0],
    )
    first_record = store.put_baseline("e1", "netflow", baseline_write(), uc="UC1", data_class="internal")
    assert first_record.version == 1
    queries_after_first_write = len(sql.statements)

    now[0] = datetime(2027, 1, 10, 10, 2, tzinfo=UTC)
    update = baseline_write(status="active", versionTime=now[0], rareEvents=None)
    second_record = store.put_baseline("e1", "netflow", update, uc="UC1", data_class="internal")

    assert second_record.version == 2
    assert second_record.rare_events == []
    assert len(sql.statements) == queries_after_first_write
    assert len(sql.executed) == 2


def test_put_baseline_cold_lineage_does_not_fall_back_after_explicit_empty_expires():
    older_internal = {
        "version": 1,
        "rare_events": '[{"kind":"maintenance","label":"older"}]',
        "data_class": "internal",
        "ts": "2027-01-10T10:00:00Z",
    }
    highest_public_empty = {
        "version": 2,
        "rare_events": "[]",
        "data_class": "public",
        "ts": "2027-01-10T10:00:00Z",
    }

    def answer(query):
        # A retention-filtered query would skip the expired public v2 row and
        # incorrectly fall back to the still-unexpired internal v1 row.
        if "ts <" in query:
            return [older_internal]
        return [highest_public_empty]

    sql = ScriptedSQL(answer)
    now = datetime(2027, 1, 10, 10, 2, tzinfo=UTC)
    store = QuestDBEventStore(
        sql,
        ROOT / "schemas/tables.sql",
        class_specific_baseline_retention_policy(),
        clock=lambda: now,
    )
    update = baseline_write(status="active", versionTime=now, rareEvents=None)

    record = store.put_baseline("e1", "netflow", update, uc="UC1", data_class="internal")

    assert record.version == 3
    assert record.rare_events == []
    assert len(sql.statements) == 1
    query = sql.statements[0]
    assert "SELECT version, rare_events, data_class, ts FROM baselines" in query
    assert "ORDER BY version DESC LIMIT 1" in query
    assert "ts <" not in query
    assert "data_class IN" not in query


def test_put_baseline_hot_cache_does_not_fall_back_after_explicit_empty_expires():
    now = [datetime(2027, 1, 10, 10, 0, tzinfo=UTC)]
    sql = ScriptedSQL(lambda q: [])
    store = QuestDBEventStore(
        sql,
        ROOT / "schemas/tables.sql",
        class_specific_baseline_retention_policy(),
        clock=lambda: now[0],
    )
    first = store.put_baseline("e1", "netflow", baseline_write(), uc="UC1", data_class="internal")
    assert first.version == 1
    explicit_empty = baseline_write(status="active", versionTime=now[0], rareEvents=[])
    second = store.put_baseline("e1", "netflow", explicit_empty, uc="UC1", data_class="public")
    assert second.version == 2
    assert second.rare_events == []
    queries_after_writes = len(sql.statements)

    now[0] = datetime(2027, 1, 10, 10, 2, tzinfo=UTC)
    update = baseline_write(status="active", versionTime=now[0], rareEvents=None)
    third = store.put_baseline("e1", "netflow", update, uc="UC1", data_class="internal")

    assert third.version == 3
    assert third.rare_events == []
    assert len(sql.statements) == queries_after_writes


def test_put_baseline_rejects_non_increasing_explicit_version_without_writing():
    store, sql = store_with(baseline_lineage_answer())
    with pytest.raises(ValueError, match="greater than"):
        store.put_baseline("e1", "netflow", baseline_write(version=2), uc="UC1", data_class="internal")
    assert sql.executed == []


def test_put_baseline_rejects_undocumented_data_class_without_writing():
    store, sql = store_with(lambda q: [])
    with pytest.raises(ValueError, match="baseline dataClass"):
        store.put_baseline("e1", "netflow", baseline_write(), uc="UC1", data_class="restricted")
    assert sql.statements == []
    assert sql.executed == []


def test_put_baseline_accepts_explicit_gap_and_preserves_unusual_json_text():
    store, sql = store_with(baseline_lineage_answer())
    rare_event = {"kind": "maintenance", "label": 'opération analyst\'s "quoted" rare event'}
    update = baseline_write(version=5, rareEvents=[rare_event])
    update.parameters["note"] = 'opération analyst\'s "quoted" parameter'
    record = store.put_baseline("e1", "netflow", update, uc="UC1", data_class="internal")
    assert record.version == 5
    assert record.rare_events == [rare_event]
    assert record.parameters["note"] == 'opération analyst\'s "quoted" parameter'
    assert "opération analyst''s" in sql.executed[0]


def test_get_baseline_filters_maps_latest_row_and_returns_none_when_absent():
    row = baseline_row(version=4, status="active")
    store, sql = store_with(lambda q: [row])
    baseline = store.get_baseline("192.0.2.20", "netflow", uc="UC1", version=4, status="active")
    assert baseline is not None
    assert baseline.version == 4
    assert baseline.status == "active"
    assert baseline.parameters["lifecycle"]["initialTrainingPeriodSeconds"] == 300
    assert baseline.rare_events == [{"kind": "maintenance", "label": "synthetic-maintenance"}]
    query = sql.statements[0]
    assert "entity = '192.0.2.20'" in query
    assert "signal = 'netflow'" in query
    assert "uc = 'UC1'" in query
    assert "version = 4" in query
    assert "status = 'active'" in query
    assert "ORDER BY version DESC LIMIT 1" in query

    empty_store, _sql = store_with(lambda q: [])
    assert empty_store.get_baseline("192.0.2.20", "netflow") is None


def window_row(signal="netflow", ts="2027-01-10T10:00:00Z", end="2027-01-10T10:05:00Z", events=3):
    return {
        "signal": signal,
        "ts": ts,
        "window_end": end,
        "features": json.dumps({"events": events}),
        "event_id": None,
        "uc": "UC1",
        "data_class": "internal",
    }


def test_search_windows_builds_overlap_filters_and_maps_rows():
    store, sql = store_with(lambda q: [window_row()])
    start = datetime(2027, 1, 10, 10, 0, tzinfo=UTC)
    end = datetime(2027, 1, 10, 10, 5, tzinfo=UTC)

    items = store.search_windows("192.0.2.20", start, end, uc="UC1", limit=100)

    query = sql.statements[0]
    assert "entity = '192.0.2.20'" in query
    assert "ts <= cast('2027-01-10T10:05:00.000000Z' as timestamp)" in query
    assert "window_end >= cast('2027-01-10T10:00:00.000000Z' as timestamp)" in query
    assert "uc = 'UC1'" in query
    assert query.endswith("ORDER BY ts ASC LIMIT 100")
    assert len(items) == 1
    assert items[0].signal == "netflow"
    assert items[0].features == {"events": 3}
    assert items[0].window_end == datetime(2027, 1, 10, 10, 5, tzinfo=UTC)


def test_search_windows_without_uc_and_limit_omits_those_clauses():
    store, sql = store_with()
    start = datetime(2027, 1, 10, 10, 0, tzinfo=UTC)
    end = datetime(2027, 1, 10, 10, 5, tzinfo=UTC)

    assert store.search_windows("192.0.2.20", start, end) == []

    query = sql.statements[0]
    assert "uc =" not in query
    assert "LIMIT" not in query
    assert query.endswith("ORDER BY ts ASC")


# --- searches ------------------------------------------------------------


def test_search_alerts_builds_every_filter_and_limit():
    alerts = fixture_alerts()
    store, sql = store_with(lambda q: [alert_row(alerts[0])])
    result = store.search_alerts(
        entity="192.0.2.20",
        from_time=datetime(2027, 1, 10, tzinfo=UTC),
        to_time=datetime(2027, 1, 11, tzinfo=UTC),
        rule="4",
        priority="high",
        uc="UC1",
        limit=5,
    )
    query = sql.statements[0]
    assert "(src = '192.0.2.20' OR dst = '192.0.2.20')" in query
    assert "ts >= cast('2027-01-10T00:00:00.000000Z' as timestamp)" in query
    assert "ts <= cast('2027-01-11T00:00:00.000000Z' as timestamp)" in query
    assert "rule_id = '4'" in query and "priority = 'high'" in query and "uc = 'UC1'" in query
    assert query.endswith("ORDER BY ts ASC, stix_id ASC LIMIT 5")
    assert result[0].stix_id == alerts[0].stix_id
    assert result[0].bundle == alerts[0].bundle


def test_search_alerts_without_filters_stays_export_safe():
    store, sql = store_with()
    assert store.search_alerts() == []
    assert sql.statements[0] == (
        "SELECT * FROM alerts WHERE data_class IN ('public', 'internal') "
        "ORDER BY ts ASC, stix_id ASC LIMIT 100"
    )


def test_get_alert_returns_none_when_absent():
    store, _ = store_with()
    assert store.get_alert("bundle--missing") is None


def test_search_alerts_pages_large_result_sets_by_keyset():
    source = fixture_alerts()[0]
    rows = []
    for index in range(205):
        alert = source.model_copy(
            update={
                "stix_id": f"bundle--page-{index:03d}",
                "timestamp": source.timestamp + timedelta(seconds=index),
                "rule_id": str(index % 3),
            }
        )
        rows.append(alert_row(alert))
    page_sizes = []

    def answer(query):
        after = re.search(r"stix_id > '([^']+)'", query)
        start = 0
        if after:
            start = next((i for i, row in enumerate(rows) if row["stix_id"] > after.group(1)), len(rows))
        limit_match = re.search(r"LIMIT (\d+)$", query)
        limit = int(limit_match.group(1)) if limit_match else len(rows)
        page = rows[start : start + limit]
        page_sizes.append(len(page))
        return page

    store, sql = store_with(answer)
    result = store.search_alerts()

    assert len(result) == 205
    assert [item.stix_id for item in result[:3]] == [rows[index]["stix_id"] for index in range(3)]
    assert len(sql.statements) == 3
    assert page_sizes == [100, 100, 5]
    assert all("stix_id >" in query for query in sql.statements[1:])


def test_search_alerts_limit_still_bounds_total_rows_across_pages():
    source = fixture_alerts()[0]
    rows = [
        alert_row(
            source.model_copy(
                update={
                    "stix_id": f"bundle--limited-{index:03d}",
                    "timestamp": source.timestamp + timedelta(seconds=index),
                }
            )
        )
        for index in range(105)
    ]

    def answer(query):
        after = re.search(r"stix_id > '([^']+)'", query)
        start = 0
        if after:
            start = next((i for i, row in enumerate(rows) if row["stix_id"] > after.group(1)), len(rows))
        limit_match = re.search(r"LIMIT (\d+)$", query)
        limit = int(limit_match.group(1)) if limit_match else len(rows)
        return rows[start : start + limit]

    store, sql = store_with(answer)
    assert len(store.search_alerts(limit=101)) == 101
    assert len(sql.statements) == 2
    assert sql.statements[0].endswith("LIMIT 100")
    assert sql.statements[1].endswith("LIMIT 1")


def test_search_detections_pages_large_result_sets_by_keyset():
    source = fixture_detection()
    rows = []
    for index in range(101):
        detection = source.model_copy(
            update={
                "event_id": f"event--page-{index:03d}",
                "timestamp": source.timestamp + timedelta(seconds=index),
                "label": f"label-{index % 2}",
            }
        )
        rows.append(
            {
                "event_id": detection.event_id,
                "detection_id": detection.detection_id,
                "ts": detection.timestamp.isoformat().replace("+00:00", "Z"),
                "label": detection.label,
                "confidence": str(detection.confidence),
                "entity": detection.entity,
                "uc": detection.uc,
                "data_class": detection.data_class,
                "payload": json.dumps(detection.payload),
            }
        )
    page_sizes = []

    def answer(query):
        if not query.startswith("SELECT * FROM detections"):
            return []
        after = re.search(r"event_id > '([^']+)'", query)
        start = 0
        if after:
            start = next((i for i, row in enumerate(rows) if row["event_id"] > after.group(1)), len(rows))
        limit_match = re.search(r"LIMIT (\d+)$", query)
        limit = int(limit_match.group(1)) if limit_match else len(rows)
        page = rows[start : start + limit]
        page_sizes.append(len(page))
        return page

    store, sql = store_with(answer)
    result = store.search_detections()

    assert len(result) == 101
    assert len(sql.statements) == 2
    assert page_sizes == [100, 1]
    assert "event_id >" in sql.statements[1]


def test_related_alerts_unknown_source_raises_key_error():
    store, _ = store_with()
    with pytest.raises(KeyError):
        store.related_alerts("bundle--missing", 60)


def test_related_alerts_shares_an_endpoint_and_excludes_source():
    alerts = fixture_alerts()
    source = alerts[2]  # 192.0.2.10 -> 192.0.2.20, rule 44
    rows = [alert_row(alert) for alert in alerts]

    def answer(q):
        if "stix_id =" in q:
            return [alert_row(source)]
        if q.startswith("SELECT count()"):
            return [{"n": 2}]
        return list(reversed(rows[:2]))

    store, sql = store_with(answer)
    related, total = store.related_alerts(source.stix_id, 60, limit=2)
    assert {alert.rule_id for alert in related} == {"4", "5"}
    assert total == 2
    assert [a.timestamp for a in related] == sorted(a.timestamp for a in related)
    count_query = sql.statements[1]
    rows_query = sql.statements[2]
    assert count_query.startswith("SELECT count() AS n FROM alerts WHERE ")
    assert rows_query.startswith("SELECT * FROM alerts WHERE ")
    assert "(src IN ('192.0.2.10', '192.0.2.20') OR dst IN ('192.0.2.10', '192.0.2.20'))" in rows_query
    assert f"stix_id != '{source.stix_id}'" in rows_query
    assert "uc = 'UC1'" in rows_query
    assert rows_query.endswith(" ORDER BY ts DESC, stix_id DESC LIMIT 2")


def test_related_alerts_without_endpoints_is_empty():
    source = fixture_alerts()[0].model_copy(update={"src": None, "dst": None})
    store, sql = store_with(lambda q: [alert_row(source)])
    assert store.related_alerts(source.stix_id, 60) == ([], 0)
    assert len(sql.statements) == 1


def test_search_detections_builds_every_filter_and_limit():
    detection = fixture_detection()
    row = {
        "event_id": detection.event_id,
        "detection_id": detection.detection_id,
        "ts": "2027-01-10T10:00:45Z",
        "label": detection.label,
        "confidence": "0.87",
        "entity": detection.entity,
        "uc": detection.uc,
        "data_class": detection.data_class,
        "payload": json.dumps(detection.payload),
    }
    store, sql = store_with(lambda q: [row])
    result = store.search_detections(
        entity="192.0.2.20",
        from_time=datetime(2027, 1, 10, tzinfo=UTC),
        to_time=datetime(2027, 1, 11, tzinfo=UTC),
        label="brute-force",
        uc="UC1",
        limit=1,
    )
    query = sql.statements[0]
    for clause in ("entity = '192.0.2.20'", "ts >= ", "ts <= ", "label = 'brute-force'", "uc = 'UC1'"):
        assert clause in query
    assert query.endswith("LIMIT 1")
    assert result[0].confidence == 0.87
    assert result[0].payload == detection.payload


def test_search_detections_without_filters_stays_export_safe():
    store, sql = store_with()
    assert store.search_detections() == []
    assert sql.statements[0] == (
        "SELECT * FROM detections WHERE data_class IN ('public', 'internal') "
        "ORDER BY ts ASC, event_id ASC LIMIT 100"
    )


# --- stats ---------------------------------------------------------------


def test_alert_stats_rejects_unknown_bucket_and_groups():
    store, sql = store_with()
    with pytest.raises(ValueError, match="bucket"):
        store.alert_stats("week", ["rule"])
    with pytest.raises(ValueError, match="group"):
        store.alert_stats("hour", ["src"])
    with pytest.raises(ValueError, match="group"):
        store.alert_stats("hour", [])
    assert sql.statements == []


def test_alert_stats_counts_per_bucket_and_group():
    rows = [
        {"bucket": "2027-01-10T10:00:00.000000Z", "rule_id": "4", "n": 2},
        {"bucket": "2027-01-10T10:00:00.000000Z", "rule_id": "5", "n": 1},
        {"bucket": "2027-01-10T11:00:00.000000Z", "rule_id": "4", "n": 1},
    ]
    store, sql = store_with(lambda q: rows)
    items = store.alert_stats("hour", ["rule"], uc="UC1")
    assert items == [
        {"bucket": "2027-01-10T10:00:00.000000Z", "count": 2, "rule": "4"},
        {"bucket": "2027-01-10T10:00:00.000000Z", "count": 1, "rule": "5"},
        {"bucket": "2027-01-10T11:00:00.000000Z", "count": 1, "rule": "4"},
    ]
    query = sql.statements[0]
    assert "uc = 'UC1'" in query
    assert "timestamp_floor('1h', ts) AS bucket" in query
    assert "count() AS n" in query
    assert "GROUP BY bucket, rule_id" in query
    assert not query.startswith("SELECT ts, rule_id, priority, uc FROM alerts")


def test_alert_stats_does_not_materialize_candidate_rows():
    aggregate_rows = [
        {
            "bucket": "2027-01-10T10:00:00.000000Z",
            "rule_id": "4",
            "priority": "high",
            "uc": "UC1",
            "n": 623085,
        }
    ]
    store, sql = store_with(lambda q: aggregate_rows)

    items = store.alert_stats("hour", ["rule", "priority", "uc"], uc="UC1")

    assert items == [
        {
            "bucket": "2027-01-10T10:00:00.000000Z",
            "count": 623085,
            "rule": "4",
            "priority": "high",
            "uc": "UC1",
        }
    ]
    assert len(sql.statements) == 1
    query = sql.statements[0]
    assert query.startswith(
        "SELECT timestamp_floor('1h', ts) AS bucket, rule_id, priority, uc, "
        "count() AS n, min(ts) AS first_ts FROM alerts"
    )
    assert "GROUP BY bucket, rule_id, priority, uc" in query
    assert "ORDER BY bucket ASC" in query
    assert "SELECT ts, rule_id, priority, uc FROM alerts" not in query


def feedback_record(rule_id="44", feedback_id="fb-store-1"):
    message = {
        "eventId": "evt-feedback-store-1",
        "eventType": "AlertFeedbackSubmitted",
        "eventSource": "secanod-api-gateway",
        "timestamp": "2027-01-10T10:06:00Z",
        "specVersion": "1.0",
        "payload": {
            "feedbackId": feedback_id,
            "uc": "UC1",
            "type": "false_negative",
            "window": {"start": "2027-01-10T10:00:00Z", "end": "2027-01-10T10:05:00Z"},
            "entity": {"ip": "192.0.2.20"},
            "expected": {"ruleId": rule_id},
            "evidenceRef": "evidence://synthetic/fn-1",
        },
    }
    return parse_feedback_message(message, default_data_class="internal")


def feedback_row(record):
    return {
        "ts": record.timestamp.isoformat().replace("+00:00", "Z"),
        "feedback_id": record.feedback_id,
        "type": record.type,
        "alert_id": record.alert_id,
        "rule_id": record.rule_id,
        "uc": record.uc,
        "data_class": record.data_class,
        "reason": record.reason,
        "evidence_ref": record.evidence_ref,
        "payload": json.dumps(record.payload),
    }


def test_insert_feedback_writes_once_then_uses_cache():
    store, sql = store_with(lambda q: [{"n": 0}])
    record = feedback_record()
    assert store.insert_feedback_if_absent(record) is True
    assert len(sql.executed) == 1
    assert sql.executed[0].lstrip().startswith("INSERT INTO feedback")
    assert sql_string(record.feedback_id) in sql.executed[0]
    queries_before = len(sql.statements)
    assert store.insert_feedback_if_absent(record) is False
    assert len(sql.executed) == 1
    assert len(sql.statements) == queries_before


def test_insert_feedback_waits_until_insert_is_read_visible():
    store, sql = store_with(lambda q: [{"n": 0}])
    sql.feedback_visible_after = 3
    record = feedback_record()

    assert store.insert_feedback_if_absent(record) is True

    assert len(sql.feedback_visibility_queries) == 3
    assert sql_string(record.feedback_id) in sql.feedback_visibility_queries[-1]


def test_insert_feedback_fails_loudly_when_insert_stays_invisible():
    store, sql = store_with(lambda q: [{"n": 0}])
    store.feedback_visibility_timeout_seconds = 0.01
    sql.feedback_visible_after = 999

    with pytest.raises(QuestDBError, match="feedback insert was not read-visible"):
        store.insert_feedback_if_absent(feedback_record())


def test_insert_feedback_skips_ids_already_in_questdb():
    store, sql = store_with(lambda q: [{"n": 1}])
    assert store.insert_feedback_if_absent(feedback_record()) is False
    assert sql.executed == []


def test_concurrent_duplicate_feedback_write_is_serialized():
    first_query_entered = threading.Event()
    release_first_query = threading.Event()
    state_lock = threading.Lock()
    inserted = 0
    queries = 0

    class RaceSQL(ScriptedSQL):
        def query(self, sql):
            nonlocal inserted, queries
            with state_lock:
                self.statements.append(sql)
                queries += 1
                count = inserted
                is_first = queries == 1
            if is_first:
                first_query_entered.set()
                release_first_query.wait()
            return [{"n": count}]

        def execute(self, sql):
            nonlocal inserted
            with state_lock:
                self.executed.append(sql)
                inserted += 1
            return {}

    sql = RaceSQL()
    store = QuestDBEventStore(sql, ROOT / "schemas/tables.sql")
    record = feedback_record()
    results = []
    errors = []

    def submit():
        try:
            results.append(store.insert_feedback_if_absent(record))
        except Exception as exc:
            errors.append(exc)

    first = threading.Thread(target=submit, daemon=True)
    second = threading.Thread(target=submit, daemon=True)
    first.start()
    try:
        assert first_query_entered.wait(timeout=5)
        second.start()
    finally:
        release_first_query.set()
    first.join(timeout=5)
    second.join(timeout=5)

    assert not first.is_alive()
    assert not second.is_alive()
    assert errors == []
    assert results.count(True) == 1
    assert results.count(False) == 1
    assert len(sql.executed) == 1


def test_insert_feedback_escapes_reason_and_evidence_text():
    record = feedback_record()
    record.reason = "analyst's reason"
    record.evidence_ref = "evidence://synthetic/operator's-note"
    store, sql = store_with(lambda q: [{"n": 0}])
    assert store.insert_feedback_if_absent(record) is True
    assert "'analyst''s reason'" in sql.executed[0]
    assert "'evidence://synthetic/operator''s-note'" in sql.executed[0]


def test_feedback_summary_counts_types_filters_uc_and_limits_latest():
    record = feedback_record()
    rows = [feedback_row(record)]

    def answer(q):
        if "SELECT count() AS n" in q and "'false_positive'" in q:
            return [{"n": 2}]
        if "SELECT count() AS n" in q and "'false_negative'" in q:
            return [{"n": 3}]
        return rows

    store, sql = store_with(answer)
    summary = store.feedback_summary("44", uc="UC1", latest_limit=2)
    assert summary["falsePositive"] == 2
    assert summary["falseNegative"] == 3
    assert summary["total"] == 5
    assert len(summary["items"]) == 1
    assert summary["items"][0].feedback_id == "fb-store-1"
    assert all("rule_id = '44'" in statement for statement in sql.statements)
    assert all("uc = 'UC1'" in statement for statement in sql.statements)
    assert "ORDER BY ts DESC LIMIT 2" in sql.statements[-1]


def test_feedback_summary_treats_empty_count_rows_as_zero():
    store, _sql = store_with(lambda q: [])
    summary = store.feedback_summary("44")
    assert summary["falsePositive"] == 0
    assert summary["falseNegative"] == 0
    assert summary["total"] == 0
    assert summary["items"] == []


def test_feedback_reads_hide_rows_whose_referenced_alert_is_not_export_visible():
    store, sql = store_with()

    store.search_feedback()
    store.feedback_summary("44")

    reference_guard = (
        "(alert_id IS NULL OR alert_id IN "
        "(SELECT stix_id FROM alerts WHERE data_class IN ('public', 'internal')))"
    )
    assert reference_guard in sql.statements[0]
    assert len(sql.statements) == 4
    assert all(reference_guard in statement for statement in sql.statements[1:])


def test_search_feedback_excludes_sensitive_rows_and_maps_filters():
    record = feedback_record()
    rows = [feedback_row(record)]
    store, sql = store_with(lambda q: rows)
    start = datetime(2027, 1, 10, 10, 0, tzinfo=UTC)
    end = datetime(2027, 1, 10, 10, 10, tzinfo=UTC)

    items = store.search_feedback(uc="UC1", from_time=start, to_time=end, limit=7)

    assert [item.feedback_id for item in items] == ["fb-store-1"]
    query = sql.statements[-1]
    assert "data_class IN ('public', 'internal')" in query
    assert "uc = 'UC1'" in query
    assert "ts >= cast('2027-01-10T10:00:00.000000Z' as timestamp)" in query
    assert "ts <= cast('2027-01-10T10:10:00.000000Z' as timestamp)" in query
    assert query.endswith("LIMIT 7")
