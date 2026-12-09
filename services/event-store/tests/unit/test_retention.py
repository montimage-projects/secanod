import json
from datetime import UTC, datetime

import pytest

from secanod_event_store.config import Settings
from secanod_event_store.models import ContractError
from secanod_event_store.retention import (
    RetentionConfigError,
    applicable_rules,
    parse_retention_policy,
)
from secanod_event_store.storage import QuestDBEventStore


class ScriptedSQL:
    def __init__(self, answer=None):
        self.statements = []
        self.executed = []
        self.answer = answer or (lambda sql: [])

    def query(self, sql):
        self.statements.append(sql)
        return self.answer(sql)

    def execute(self, sql):
        self.executed.append(sql)
        return {}

    def ping(self):
        return True

    def close(self):
        pass


def store_with_policy(raw, answer=None):
    sql = ScriptedSQL(answer)

    def clock():
        return datetime(2027, 1, 10, 12, tzinfo=UTC)

    return QuestDBEventStore(sql, "schemas/tables.sql", parse_retention_policy(raw), clock=clock), sql


def test_empty_or_absent_retention_policy_is_disabled():
    assert parse_retention_policy(None).rules == ()
    assert parse_retention_policy("  ").rules == ()


def test_retention_policy_parses_wildcards_and_exact_rules():
    raw = json.dumps(
        [
            {"table": "alerts", "uc": "UC1", "dataClass": "sensitive", "ttlSeconds": 60},
            {"dataClass": "sensitive", "ttlSeconds": 600},
        ]
    )
    policy = parse_retention_policy(raw)
    assert policy.rules[0].ttl_seconds == 60
    assert policy.rules[1].table == "*"
    assert applicable_rules(policy, "alerts") == policy.rules
    assert applicable_rules(policy, "windows") == (policy.rules[1],)


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        ("{bad", "not valid JSON"),
        ("{}", "JSON list"),
        ('[{"table":"alerts","ttlSeconds":0}]', "positive integer"),
        ('[{"table":"other","ttlSeconds":1}]', "table"),
        ('[{"dataClass":"restricted","ttlSeconds":1}]', "dataClass"),
        ('[{"ttlSeconds":1,"extra":true}]', "unknown keys"),
    ],
)
def test_retention_policy_rejects_invalid_config(raw, match):
    with pytest.raises(RetentionConfigError, match=match):
        parse_retention_policy(raw)


def test_retention_sql_uses_uc_and_data_class_specific_cutoffs():
    raw = json.dumps(
        [
            {"table": "alerts", "uc": "UC1", "dataClass": "sensitive", "ttlSeconds": 60},
            {"table": "alerts", "dataClass": "sensitive", "ttlSeconds": 600},
            {"table": "alerts", "dataClass": "internal", "ttlSeconds": 3600},
        ]
    )
    store, sql = store_with_policy(raw)
    assert store.search_alerts() == []
    query = sql.statements[0]
    assert (
        "uc = 'UC1' AND data_class = 'sensitive' AND ts < cast('2027-01-10T11:59:00.000000Z' as timestamp)"
        in query
    )
    assert "data_class = 'sensitive'" in query
    assert "NOT (uc = 'UC1' AND data_class = 'sensitive')" in query
    assert "ts < cast('2027-01-10T11:50:00.000000Z' as timestamp)" in query
    assert "data_class = 'internal'" in query
    assert "ts < cast('2027-01-10T11:00:00.000000Z' as timestamp)" in query


def test_outward_alert_sql_excludes_sensitive_and_unknown_classes():
    store, sql = store_with_policy(None)
    store.get_alert("bundle--one")
    assert "data_class IN ('public', 'internal')" in sql.statements[0]

    store.get_alert("bundle--one", include_sensitive=True)
    assert "data_class IN" not in sql.statements[1]


def test_read_path_treats_overflowing_ttl_as_non_expiring_and_preserves_precedence():
    raw = json.dumps(
        [
            {"table": "alerts", "uc": "UC1", "dataClass": "internal", "ttlSeconds": 1000000000000},
            {"table": "alerts", "ttlSeconds": 60},
        ]
    )
    store, sql = store_with_policy(raw)

    assert store.search_alerts() == []

    query = sql.statements[0]
    assert "uc = 'UC1' AND data_class = 'internal' AND 1 = 0" in query
    assert "NOT (uc = 'UC1' AND data_class = 'internal')" in query
    assert "ts < cast('2027-01-10T11:59:00.000000Z' as timestamp)" in query


def test_training_export_read_paths_stay_export_safe_and_apply_retention():
    raw = json.dumps(
        [
            {"table": "feedback", "ttlSeconds": 60},
            {"table": "windows", "ttlSeconds": 120},
        ]
    )
    store, sql = store_with_policy(raw)
    start = datetime(2027, 1, 10, 10, 0, tzinfo=UTC)
    end = datetime(2027, 1, 10, 10, 5, tzinfo=UTC)

    store.search_feedback()
    store.search_windows("192.0.2.20", start, end)

    feedback_query, windows_query = sql.statements
    assert "data_class IN ('public', 'internal')" in feedback_query
    assert "ts < cast('2027-01-10T11:59:00.000000Z' as timestamp)" in feedback_query
    assert "data_class IN ('public', 'internal')" in windows_query
    assert "ts < cast('2027-01-10T11:58:00.000000Z' as timestamp)" in windows_query


def test_baseline_read_path_stays_export_safe_and_applies_retention():
    store, sql = store_with_policy('[{"table":"baselines","ttlSeconds":60}]')

    store.get_baseline("192.0.2.20", "netflow")

    query = sql.statements[0]
    assert "data_class IN ('public', 'internal')" in query
    assert "ts < cast('2027-01-10T11:59:00.000000Z' as timestamp)" in query


def test_retention_sweep_derives_the_cutoff_from_the_policy_horizon():
    def answer(sql):
        if "FROM alerts" in sql:
            return [{"oldest_any": "2027-01-01T00:00:00Z", "newest_any": "2027-01-10T00:00:00Z"}]
        return [{"oldest_any": None, "newest_any": None}]

    store, sql = store_with_policy('[{"table":"alerts","ttlSeconds":86400}]', answer)
    # now minus the longest applicable TTL is 2027-01-09T12:00Z, floored to a UTC day.
    assert store.sweep_retention() == {"alerts": "2027-01-09"}
    assert sql.executed == [
        (
            "ALTER TABLE alerts DROP PARTITION WHERE ts < "
            "to_timestamp('2027-01-09:00:00:00', 'yyyy-MM-dd:HH:mm:ss')"
        )
    ]
    # The cutoff is a closed clock-and-policy horizon: stored row contents are
    # never consulted for expiry, so a delayed out-of-order write cannot race the drop.
    assert not any("oldest_unexpired" in statement for statement in sql.statements)


def test_retention_sweep_cutoff_never_moves_later_because_of_stored_rows():
    # Every stored row is recent, so a row-content-derived cutoff would land on
    # 2027-01-10 and drop the 2027-01-09 partition — which can still receive
    # unexpired writes (rows after 2027-01-09T12:00Z are within the TTL).
    def answer(sql):
        if "FROM alerts" in sql:
            return [{"oldest_any": "2027-01-08T00:00:00Z", "newest_any": "2027-01-10T11:00:00Z"}]
        return [{"oldest_any": None, "newest_any": None}]

    store, sql = store_with_policy('[{"table":"alerts","ttlSeconds":86400}]', answer)
    assert store.sweep_retention() == {"alerts": "2027-01-09"}
    assert sql.executed == [
        (
            "ALTER TABLE alerts DROP PARTITION WHERE ts < "
            "to_timestamp('2027-01-09:00:00:00', 'yyyy-MM-dd:HH:mm:ss')"
        )
    ]


def test_retention_sweep_uses_the_longest_applicable_ttl_as_horizon():
    def answer(sql):
        if "FROM alerts" in sql:
            return [{"oldest_any": "2027-01-01T00:00:00Z", "newest_any": "2027-01-10T00:00:00Z"}]
        return [{"oldest_any": None, "newest_any": None}]

    raw = json.dumps(
        [
            {"table": "alerts", "uc": "UC1", "dataClass": "sensitive", "ttlSeconds": 60},
            {"table": "alerts", "ttlSeconds": 172800},
        ]
    )
    store, sql = store_with_policy(raw, answer)
    # A UC2 row matches only the catch-all two-day rule, so the one-hour UC1
    # rule must not shrink the physical horizon.
    assert store.sweep_retention() == {"alerts": "2027-01-08"}
    assert sql.executed == [
        (
            "ALTER TABLE alerts DROP PARTITION WHERE ts < "
            "to_timestamp('2027-01-08:00:00:00', 'yyyy-MM-dd:HH:mm:ss')"
        )
    ]


def test_retention_sweep_skips_tables_without_catch_all_coverage():
    def answer(sql):
        if "FROM alerts" in sql:
            return [{"oldest_any": "2020-01-01T00:00:00Z", "newest_any": "2020-01-02T00:00:00Z"}]
        if "FROM detections" in sql:
            return [{"oldest_any": "2027-01-01T00:00:00Z", "newest_any": "2027-01-10T00:00:00Z"}]
        return [{"oldest_any": None, "newest_any": None}]

    raw = json.dumps(
        [
            {"table": "alerts", "uc": "UC1", "ttlSeconds": 60},
            {"table": "detections", "ttlSeconds": 86400},
        ]
    )
    store, sql = store_with_policy(raw, answer)
    # alerts rules cover only UC1 rows, so alerts rows outside the policy never
    # expire and no finite safe horizon exists; detections has a catch-all.
    assert store.sweep_retention() == {"detections": "2027-01-09"}
    assert sql.executed == [
        (
            "ALTER TABLE detections DROP PARTITION WHERE ts < "
            "to_timestamp('2027-01-09:00:00:00', 'yyyy-MM-dd:HH:mm:ss')"
        )
    ]
    assert not any("FROM alerts" in statement for statement in sql.statements)


def test_retention_sweep_keeps_the_newest_partition_when_every_row_is_expired():
    def answer(sql):
        if "FROM alerts" in sql:
            return [{"oldest_any": "2027-01-01T00:00:00Z", "newest_any": "2027-01-03T00:00:00Z"}]
        return [{"oldest_any": None, "newest_any": None}]

    store, sql = store_with_policy('[{"table":"alerts","ttlSeconds":60}]', answer)
    assert store.sweep_retention() == {"alerts": "2027-01-03"}
    assert sql.executed == [
        (
            "ALTER TABLE alerts DROP PARTITION WHERE ts < "
            "to_timestamp('2027-01-03:00:00:00', 'yyyy-MM-dd:HH:mm:ss')"
        )
    ]


def test_retention_sweep_skips_ttl_beyond_the_representable_horizon():
    store, sql = store_with_policy('[{"table":"alerts","ttlSeconds":1000000000000}]')
    assert store.sweep_retention() == {}
    assert sql.executed == []


def test_settings_rejects_invalid_default_data_class():
    with pytest.raises(ContractError, match="SECANOD_DATA_CLASS"):
        Settings(data_class="restricted")
