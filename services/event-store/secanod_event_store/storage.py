"""QuestDB-backed implementation of the Event Store schema and queries."""

import json
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from .contracts import deterministic_bundle_timestamp, format_datetime, parse_datetime
from .models import (
    AlertRecord,
    BaselineRecord,
    BaselineWriteRequest,
    ContractError,
    DetectionRecord,
    FeedbackRecord,
    WindowItem,
    WindowSnapshot,
    validate_data_class,
)
from .retention import RETENTION_TABLES, WILDCARD, RetentionPolicy, RetentionRule, applicable_rules

log = logging.getLogger(__name__)

BASELINE_LINEAGE_CACHE_SIZE = 1024
WRITE_VISIBILITY_POLL_SECONDS = 0.05
RELATED_ALERTS_DEFAULT_LIMIT = 100
RELATED_ALERTS_MAX_LIMIT = 100
ALERT_BATCH_SIZE = 500
ALERT_BATCH_WRITE_WORKERS = 4
ALERT_INSERT_MAX_QUERY_LENGTH = 45_000
SEEN_ALERT_IDS_LIMIT = 200_000
QUERY_PAGE_SIZE = 100
ALERT_INSERT_PREFIX = (
    "INSERT INTO alerts (ts, stix_id, rule_id, priority, src, dst, uc, data_class, payload) VALUES "
)
ALERT_ID_LOOKUP_PREFIX = "SELECT DISTINCT stix_id FROM alerts WHERE stix_id IN ("
ALERT_ID_LOOKUP_SUFFIX = ")"


@dataclass
class _BaselineLineage:
    latest_version: int
    rare_version: int | None
    rare_events: list[dict[str, Any]]
    rare_data_class: str | None
    rare_ts: datetime | None


class QuestDBError(RuntimeError):
    pass


class QuestDBClient:
    """Small synchronous client for QuestDB's HTTP SQL endpoint."""

    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        self._client = httpx.Client(base_url=base_url.rstrip("/"), timeout=timeout)

    def close(self) -> None:
        self._client.close()

    def execute(self, sql: str) -> dict[str, Any]:
        try:
            response = self._client.get("/exec", params={"query": sql})
        except httpx.HTTPError as exc:
            raise QuestDBError(f"QuestDB request failed: {exc}") from exc
        if response.status_code >= 400:
            raise QuestDBError(f"QuestDB HTTP {response.status_code}: {response.text[:500]}")
        try:
            body = response.json()
        except json.JSONDecodeError as exc:
            raise QuestDBError("QuestDB returned non-JSON output") from exc
        if body.get("error"):
            raise QuestDBError(f"QuestDB SQL error: {body['error']}")
        return body

    def write_ilp(self, payload: str) -> None:
        """Write InfluxDB Line Protocol rows through QuestDB's HTTP ingest endpoint.

        Line timestamps are microseconds since the epoch and the request pins
        ``precision=us`` so QuestDB reads them at its native storage precision.
        Microseconds match both the QuestDB timestamp type and Python datetime
        precision, so every contract-valid timestamp stays representable — the
        default nanosecond precision would overflow a signed 64-bit integer for
        datetimes outside 1677–2262 and the server would reject the batch.
        """
        try:
            response = self._client.post(
                "/write",
                params={"precision": "us"},
                content=payload.encode("utf-8"),
                headers={"Content-Type": "text/plain; charset=utf-8"},
            )
        except httpx.HTTPError as exc:
            raise QuestDBError(f"QuestDB ILP request failed: {exc}") from exc
        if response.status_code >= 400:
            raise QuestDBError(f"QuestDB ILP HTTP {response.status_code}: {response.text[:500]}")

    def query(self, sql: str) -> list[dict[str, Any]]:
        body = self.execute(sql)
        columns = [column["name"] for column in body.get("columns", [])]
        return [dict(zip(columns, row, strict=False)) for row in body.get("dataset", [])]

    def ping(self) -> bool:
        try:
            self.execute("SELECT 1")
        except QuestDBError:
            return False
        return True


def sql_string(value: str | None) -> str:
    if value is None:
        return "null"
    return "'" + str(value).replace("'", "''") + "'"


def sql_timestamp(value: datetime) -> str:
    return f"cast({sql_string(format_datetime(value))} as timestamp)"


def compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def load_schema_statements(path: str | Path) -> list[str]:
    text = Path(path).read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if not line.strip().startswith("--")]
    return [statement.strip() for statement in "\n".join(lines).split(";") if statement.strip()]


def _parse_row_time(value: Any) -> datetime:
    return parse_datetime(value, "QuestDB timestamp")


def _alert_insert_row(alert: AlertRecord) -> str:
    return (
        f"({sql_timestamp(alert.timestamp)}, {sql_string(alert.stix_id)}, "
        f"{sql_string(alert.rule_id)}, {sql_string(alert.priority)}, "
        f"{sql_string(alert.src)}, {sql_string(alert.dst)}, "
        f"{sql_string(alert.uc)}, {sql_string(alert.data_class)}, "
        f"{sql_string(compact_json(alert.bundle))})"
    )


def _encoded_query_length(sql: str) -> int:
    return len(quote(sql, safe=""))


def validate_alert_insert_size(alert: AlertRecord) -> None:
    sql = ALERT_INSERT_PREFIX + _alert_insert_row(alert)
    if _encoded_query_length(sql) > ALERT_INSERT_MAX_QUERY_LENGTH:
        raise ContractError("alert payload exceeds the encoded QuestDB insert size limit")


def _alerts_insert_statement_batches(
    alerts: list[AlertRecord], max_query_length: int = ALERT_INSERT_MAX_QUERY_LENGTH
) -> list[tuple[str, list[str]]]:
    """Build bounded multi-row INSERT statements with the alert ids in each."""
    batches: list[tuple[str, list[str]]] = []
    rows: list[str] = []
    row_ids: list[str] = []
    prefix_length = _encoded_query_length(ALERT_INSERT_PREFIX)
    length = prefix_length
    separator_length = _encoded_query_length(", ")
    for alert in alerts:
        row = _alert_insert_row(alert)
        row_length = _encoded_query_length(row)
        separator = separator_length if rows else 0
        if rows and length + separator + row_length > max_query_length:
            batches.append((ALERT_INSERT_PREFIX + ", ".join(rows), row_ids))
            rows = []
            row_ids = []
            length = prefix_length
            separator = 0
        rows.append(row)
        row_ids.append(alert.stix_id)
        length += separator + row_length
    if rows:
        batches.append((ALERT_INSERT_PREFIX + ", ".join(rows), row_ids))
    return batches


def _alert_has_deterministic_timestamp(alert: AlertRecord) -> bool:
    return deterministic_bundle_timestamp(alert.bundle) is not None


def _alert_id_lookup_statements(
    stix_ids: list[str], max_query_length: int = ALERT_INSERT_MAX_QUERY_LENGTH
) -> list[str]:
    """Build bounded IN-list lookups for envelope-timestamped alert ids."""
    statements: list[str] = []
    literals: list[str] = []
    separator_length = _encoded_query_length(", ")
    length = _encoded_query_length(ALERT_ID_LOOKUP_PREFIX) + _encoded_query_length(ALERT_ID_LOOKUP_SUFFIX)
    base_length = length
    for stix_id in stix_ids:
        literal = sql_string(stix_id)
        literal_length = _encoded_query_length(literal)
        separator = separator_length if literals else 0
        if literals and length + separator + literal_length > max_query_length:
            statements.append(ALERT_ID_LOOKUP_PREFIX + ", ".join(literals) + ALERT_ID_LOOKUP_SUFFIX)
            literals = []
            length = base_length
            separator = 0
        literals.append(literal)
        length += separator + literal_length
    if literals:
        statements.append(ALERT_ID_LOOKUP_PREFIX + ", ".join(literals) + ALERT_ID_LOOKUP_SUFFIX)
    return statements


def _has_ilp_control_characters(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in str(value))


def _ilp_tag_text(value: str) -> str:
    text = str(value)
    if _has_ilp_control_characters(text):
        raise ContractError("alert symbol contains control characters that ILP cannot represent")
    return text


def _ilp_escape_tag(value: str) -> str:
    text = _ilp_tag_text(value)
    return text.replace("\\", "\\\\").replace(" ", "\\ ").replace(",", "\\,").replace("=", "\\=")


def _ilp_escape_string(value: str) -> str:
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


QUESTDB_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def validate_alert_timestamp_representable(alert: AlertRecord) -> None:
    """Reject an alert timestamp no QuestDB write interface can persist.

    QuestDB refuses designated timestamps before 1970-01-01 on ILP and SQL
    writes alike, so a pre-epoch alert can never be stored. Rejecting it at
    the parse/drop boundary prevents the ingest worker from retrying the
    server's write error forever.
    """
    if alert.timestamp.astimezone(UTC) < QUESTDB_EPOCH:
        raise ContractError("alert timestamp is before 1970-01-01, which QuestDB cannot store")


def _alert_requires_sql_fallback(alert: AlertRecord) -> bool:
    """Return whether symbol text cannot be represented in an ILP line.

    ILP symbol values escape spaces, commas, backslashes and equals signs but
    have no encoding for control characters — a newline would split the row
    into two lines, and QuestDB then writes the fragments into the wrong
    tables. Those contract-valid values instead use the SQL fallback path,
    whose string literals carry control characters exactly. The JSON payload
    never triggers fallback: json.dumps escapes control characters, so the
    ILP string field does not break line framing.
    """
    return any(
        value is not None and _has_ilp_control_characters(value)
        for value in (
            alert.stix_id,
            alert.rule_id,
            alert.priority,
            alert.src,
            alert.dst,
            alert.uc,
            alert.data_class,
        )
    )


def _timestamp_micros(value: datetime) -> int:
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    delta = value.astimezone(UTC) - epoch
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def _alert_ilp_line(alert: AlertRecord) -> str:
    tags = []
    for column, value in (
        ("stix_id", alert.stix_id),
        ("rule_id", alert.rule_id),
        ("priority", alert.priority),
        ("src", alert.src),
        ("dst", alert.dst),
        ("uc", alert.uc),
        ("data_class", alert.data_class),
    ):
        if value is not None:
            tags.append(f"{column}={_ilp_escape_tag(value)}")
    return (
        "alerts,"
        + ",".join(tags)
        + " payload="
        + _ilp_escape_string(compact_json(alert.bundle))
        + " "
        + str(_timestamp_micros(alert.timestamp))
    )


class QuestDBEventStore:
    def __init__(
        self,
        client: QuestDBClient,
        schema_file: str | Path,
        retention_policy: RetentionPolicy | None = None,
        clock=None,
        baseline_visibility_timeout_seconds: float = 10.0,
        feedback_visibility_timeout_seconds: float = 10.0,
    ):
        self.client = client
        self.schema_file = Path(schema_file)
        self.retention_policy = retention_policy or RetentionPolicy()
        self._clock = clock or (lambda: datetime.now(UTC))
        self.baseline_visibility_timeout_seconds = baseline_visibility_timeout_seconds
        self.feedback_visibility_timeout_seconds = feedback_visibility_timeout_seconds
        self._seen_alert_ids: OrderedDict[str, None] = OrderedDict()
        self._seen_alert_ids_lock = threading.Lock()
        self._seen_detection_event_ids: set[str] = set()
        self._seen_feedback_ids: set[str] = set()
        self._feedback_insert_lock = threading.Lock()
        self._baseline_insert_lock = threading.Lock()
        self._baseline_latest: OrderedDict[tuple[str, str, str], _BaselineLineage] = OrderedDict()

    def close(self) -> None:
        self.client.close()

    def init_schema(self) -> None:
        for statement in load_schema_statements(self.schema_file):
            self.client.execute(statement)

    def healthy(self) -> bool:
        return self.client.ping()

    def _rule_match(self, rule: RetentionRule) -> str:
        clauses = []
        if rule.uc != "*":
            clauses.append(f"uc = {sql_string(rule.uc)}")
        if rule.data_class != "*":
            clauses.append(f"data_class = {sql_string(rule.data_class)}")
        return " AND ".join(clauses) or "1 = 1"

    def _expired_clause(self, table: str, now: datetime | None = None) -> str:
        rules = applicable_rules(self.retention_policy, table)
        if not rules:
            return ""
        moment = now or self._clock()
        parts = []
        higher_precedence = []
        for rule in rules:
            conditions = [self._rule_match(rule)]
            conditions.extend(f"NOT ({self._rule_match(previous)})" for previous in higher_precedence)
            try:
                cutoff = moment - timedelta(seconds=rule.ttl_seconds)
            except OverflowError:
                # Beyond-range retention expires no row, but the rule still
                # shadows lower-precedence rules through higher_precedence.
                conditions.append("1 = 0")
            else:
                conditions.append(f"ts < {sql_timestamp(cutoff)}")
            parts.append("(" + " AND ".join(conditions) + ")")
            higher_precedence.append(rule)
        return " OR ".join(parts)

    def _row_is_expired(
        self,
        table: str,
        uc: str,
        data_class: str | None,
        ts: datetime,
        now: datetime | None = None,
    ) -> bool:
        """Python equivalent of read-time expiry for one already-retrieved row."""
        moment = now or self._clock()
        row_time = parse_datetime(ts, "row timestamp")
        for rule in applicable_rules(self.retention_policy, table):
            if rule.uc != WILDCARD and rule.uc != uc:
                continue
            if rule.data_class != WILDCARD and rule.data_class != data_class:
                continue
            try:
                cutoff = moment - timedelta(seconds=rule.ttl_seconds)
            except OverflowError:
                return False
            return row_time < cutoff
        return False

    def _feedback_reference_visibility_clause(self) -> str:
        alert_where = self._where("alerts", [])
        return f"(alert_id IS NULL OR alert_id IN (SELECT stix_id FROM alerts{alert_where}))"

    def _visibility_clauses(self, table: str, include_sensitive: bool = False) -> list[str]:
        clauses = []
        if not include_sensitive:
            clauses.append("data_class IN ('public', 'internal')")
            if table == "feedback":
                # Legacy feedback written before classification propagation must not
                # expose a reference to an alert that is not itself export-visible.
                clauses.append(self._feedback_reference_visibility_clause())
        expired = self._expired_clause(table)
        if expired:
            clauses.append(f"NOT ({expired})")
        return clauses

    def _where(self, table: str, clauses: list[str], include_sensitive: bool = False) -> str:
        all_clauses = list(clauses) + self._visibility_clauses(table, include_sensitive)
        return " WHERE " + " AND ".join(all_clauses) if all_clauses else ""

    def sweep_retention(self) -> dict[str, str]:
        """Drop inactive day partitions that cannot contain an unexpired row.

        Exact row expiry is enforced by read visibility. QuestDB can physically
        remove only whole inactive partitions, so the physical cutoff is a
        closed horizon derived only from the policy and the clock: the longest
        applicable TTL floored to a UTC day. Any row — whenever it commits,
        including delayed out-of-order writes — that lands in a partition
        before that horizon is already expired under every rule, so the drop
        can never delete an unexpired row nor race ingest. A table is swept
        only when its applicable rules include a catch-all ``uc=*`` /
        ``dataClass=*`` rule: without one, rows outside the policy never
        expire and no finite safe horizon exists. The newest populated
        partition is always kept by moving the cutoff earlier, never later.
        """
        now = self._clock()
        dropped = {}
        for table in RETENTION_TABLES:
            rules = applicable_rules(self.retention_policy, table)
            if not any(rule.uc == WILDCARD and rule.data_class == WILDCARD for rule in rules):
                continue
            max_ttl = max(rule.ttl_seconds for rule in rules)
            try:
                horizon = now - timedelta(seconds=max_ttl)
            except OverflowError:
                # A TTL beyond the representable datetime range means no
                # realistic partition can ever be old enough to drop.
                continue
            cutoff_day = horizon.astimezone(UTC).date()
            bounds = self.client.query(f"SELECT min(ts) AS oldest_any, max(ts) AS newest_any FROM {table}")
            if not bounds or bounds[0].get("oldest_any") is None:
                continue
            oldest_day = _parse_row_time(bounds[0]["oldest_any"]).astimezone(UTC).date()
            newest_day = _parse_row_time(bounds[0]["newest_any"]).astimezone(UTC).date()
            if newest_day < cutoff_day:
                cutoff_day = newest_day
            if cutoff_day <= oldest_day:
                continue
            cutoff = cutoff_day.isoformat()
            partition_start = cutoff + ":00:00:00"
            self.client.execute(
                f"ALTER TABLE {table} DROP PARTITION WHERE ts < "
                f"to_timestamp({sql_string(partition_start)}, 'yyyy-MM-dd:HH:mm:ss')"
            )
            dropped[table] = cutoff
        return dropped

    def _exists(self, table: str, column: str, value: str) -> bool:
        rows = self.client.query(f"SELECT count() AS n FROM {table} WHERE {column} = {sql_string(value)}")
        return bool(rows and int(rows[0].get("n") or 0) > 0)

    def insert_alert_if_absent(self, alert: AlertRecord) -> bool:
        validate_data_class(alert.data_class, "alert dataClass")
        with self._seen_alert_ids_lock:
            already_seen = alert.stix_id in self._seen_alert_ids
        if already_seen or self._exists("alerts", "stix_id", alert.stix_id):
            return False
        sql = f"""
INSERT INTO alerts (ts, stix_id, rule_id, priority, src, dst, uc, data_class, payload)
VALUES ({sql_timestamp(alert.timestamp)}, {sql_string(alert.stix_id)}, {sql_string(alert.rule_id)},
        {sql_string(alert.priority)}, {sql_string(alert.src)}, {sql_string(alert.dst)},
        {sql_string(alert.uc)}, {sql_string(alert.data_class)}, {sql_string(compact_json(alert.bundle))})
"""
        self.client.execute(sql)
        self._remember_alert_id(alert.stix_id)
        return True

    def insert_alerts_batch(self, alerts: Iterable[AlertRecord]) -> tuple[int, int]:
        """Insert alerts in bounded chunks; return (submitted, duplicates).

        Flood write path (Kafka ingest): deduplicates against the in-memory
        recent-id cache and ids collected across the whole synchronous input
        batch before any write. Ordinary alerts whose timestamps are
        deterministic from immutable bundle content then rely on QuestDB's
        native ``DEDUP UPSERT KEYS(ts, stix_id)`` for redeliveries outside that
        cache — including worker restarts, write retries and concurrent chunk
        writes — with no read-before-write lookup. The schema also permits the
        narrow class of alerts whose timestamp can come only from the transport
        envelope; because that timestamp may change on republication, exactly
        those uncached ids are first looked up in bounded batched ``IN`` SELECT
        statements (never one query per alert). Every lookup for the batch
        completes before any chunk write starts, so duplicates cannot slip
        through by landing in different 500-row chunks.

        Ordinary alerts use bounded InfluxDB Line Protocol batches through
        QuestDB's HTTP /write endpoint, the ingest interface named in
        architecture.md. The small subset whose contract-valid symbol values
        contain control characters cannot be represented in ILP line framing;
        only those rows use bounded multi-row SQL INSERTs through /exec.
        Independent chunks are written concurrently inside one synchronous
        batch after the duplicate filtering above, so Kafka offsets still
        commit only after every chunk write has succeeded. The Kafka worker
        bounds one synchronous input batch at ``BATCH_MAX_MESSAGES`` messages,
        which also bounds the id sets and lookup lists held here.

        QuestDB deduplication does not report how many rows it discarded, so
        the returned duplicate count covers duplicates detected before writing;
        a database-deduplicated exact redelivery is counted as submitted.
        """
        duplicates = 0
        pending: list[AlertRecord] = []
        pending_ids: set[str] = set()
        for alert in alerts:
            validate_data_class(alert.data_class, "alert dataClass")
            validate_alert_insert_size(alert)
            validate_alert_timestamp_representable(alert)
            with self._seen_alert_ids_lock:
                already_seen = alert.stix_id in self._seen_alert_ids
            if already_seen or alert.stix_id in pending_ids:
                duplicates += 1
                continue
            pending.append(alert)
            pending_ids.add(alert.stix_id)
        if not pending:
            return 0, duplicates

        lookup_ids = [alert.stix_id for alert in pending if not _alert_has_deterministic_timestamp(alert)]
        existing_ids: set[str] = set()
        for statement in _alert_id_lookup_statements(lookup_ids):
            for row in self.client.query(statement):
                stix_id = row.get("stix_id")
                if isinstance(stix_id, str):
                    existing_ids.add(stix_id)
        if existing_ids:
            self._remember_alert_ids(existing_ids)
            surviving: list[AlertRecord] = []
            for alert in pending:
                if alert.stix_id in existing_ids:
                    duplicates += 1
                else:
                    surviving.append(alert)
            pending = surviving
        if not pending:
            return 0, duplicates

        chunks = [
            pending[start : start + ALERT_BATCH_SIZE] for start in range(0, len(pending), ALERT_BATCH_SIZE)
        ]
        if len(chunks) == 1:
            chunk_inserted, chunk_duplicates = self._execute_alert_batch(chunks[0])
            return chunk_inserted, duplicates + chunk_duplicates

        workers = min(ALERT_BATCH_WRITE_WORKERS, len(chunks))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="alert-writer") as executor:
            results = list(executor.map(self._execute_alert_batch, chunks))
        inserted = sum(chunk_inserted for chunk_inserted, _ in results)
        duplicates += sum(chunk_duplicates for _, chunk_duplicates in results)
        return inserted, duplicates

    def _execute_alert_batch(self, alerts: list[AlertRecord]) -> tuple[int, int]:
        ilp_alerts = []
        sql_fallback_alerts = []
        for alert in alerts:
            if _alert_requires_sql_fallback(alert):
                sql_fallback_alerts.append(alert)
            else:
                ilp_alerts.append(alert)
        if ilp_alerts:
            payload = "\n".join(_alert_ilp_line(alert) for alert in ilp_alerts) + "\n"
            self.client.write_ilp(payload)
            self._remember_alert_ids({alert.stix_id for alert in ilp_alerts})
        for statement, statement_ids in _alerts_insert_statement_batches(sql_fallback_alerts):
            self.client.execute(statement)
            self._remember_alert_ids(set(statement_ids))
        return len(alerts), 0

    def _remember_alert_id(self, stix_id: str) -> None:
        with self._seen_alert_ids_lock:
            self._seen_alert_ids[stix_id] = None
            self._seen_alert_ids.move_to_end(stix_id)
            while len(self._seen_alert_ids) > SEEN_ALERT_IDS_LIMIT:
                self._seen_alert_ids.popitem(last=False)

    def _remember_alert_ids(self, stix_ids: set[str]) -> None:
        for stix_id in stix_ids:
            self._remember_alert_id(stix_id)

    def insert_detection_if_absent(self, detection: DetectionRecord) -> bool:
        validate_data_class(detection.data_class, "detection dataClass")
        if detection.event_id in self._seen_detection_event_ids or self._exists(
            "detections", "event_id", detection.event_id
        ):
            return False
        sql = f"""
INSERT INTO detections (ts, event_id, detection_id, label, confidence, entity, uc, data_class, payload)
VALUES ({sql_timestamp(detection.timestamp)}, {sql_string(detection.event_id)},
        {sql_string(detection.detection_id)}, {sql_string(detection.label)}, {detection.confidence},
        {sql_string(detection.entity)}, {sql_string(detection.uc)}, {sql_string(detection.data_class)},
        {sql_string(compact_json(detection.payload))})
"""
        self.client.execute(sql)
        self._seen_detection_event_ids.add(detection.event_id)
        return True

    def insert_feedback_if_absent(self, feedback: FeedbackRecord) -> bool:
        validate_data_class(feedback.data_class, "feedback dataClass")
        with self._feedback_insert_lock:
            if feedback.feedback_id in self._seen_feedback_ids or self._exists(
                "feedback", "feedback_id", feedback.feedback_id
            ):
                return False
            sql = f"""
INSERT INTO feedback (ts, feedback_id, type, alert_id, rule_id, uc, data_class, reason, evidence_ref, payload)
VALUES ({sql_timestamp(feedback.timestamp)}, {sql_string(feedback.feedback_id)},
        {sql_string(feedback.type)}, {sql_string(feedback.alert_id)}, {sql_string(feedback.rule_id)},
        {sql_string(feedback.uc)}, {sql_string(feedback.data_class)}, {sql_string(feedback.reason)},
        {sql_string(feedback.evidence_ref)}, {sql_string(compact_json(feedback.payload))})
"""
            self.client.execute(sql)
            self._seen_feedback_ids.add(feedback.feedback_id)
            self._wait_for_feedback_visibility(feedback.feedback_id)
            return True

    def _wait_for_feedback_visibility(self, feedback_id: str) -> None:
        sql = f"SELECT 1 FROM feedback WHERE feedback_id = {sql_string(feedback_id)} LIMIT 1"
        deadline = time.monotonic() + self.feedback_visibility_timeout_seconds
        while True:
            try:
                if self.client.query(sql):
                    return
            except QuestDBError:
                pass
            if time.monotonic() >= deadline:
                raise QuestDBError("feedback insert was not read-visible before the timeout")
            time.sleep(WRITE_VISIBILITY_POLL_SECONDS)

    def _feedback_count(self, where: str, feedback_type: str) -> int:
        rows = self.client.query(
            f"SELECT count() AS n FROM feedback WHERE {where} AND type = {sql_string(feedback_type)}"
        )
        return int(rows[0].get("n") or 0) if rows else 0

    def search_feedback(
        self,
        uc: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        limit: int | None = None,
    ) -> list[FeedbackRecord]:
        clauses = []
        if uc:
            clauses.append(f"uc = {sql_string(uc)}")
        if from_time:
            clauses.append(f"ts >= {sql_timestamp(from_time)}")
        if to_time:
            clauses.append(f"ts <= {sql_timestamp(to_time)}")
        sql = "SELECT * FROM feedback" + self._where("feedback", clauses) + " ORDER BY ts ASC"
        if limit is not None:
            sql += f" LIMIT {int(limit)}"
        return [self._row_to_feedback(row) for row in self.client.query(sql)]

    def feedback_summary(self, rule_id: str, uc: str | None = None, latest_limit: int = 5) -> dict[str, Any]:
        clauses = [f"rule_id = {sql_string(rule_id)}"]
        if uc:
            clauses.append(f"uc = {sql_string(uc)}")
        where = " AND ".join(clauses + self._visibility_clauses("feedback"))
        false_positive = self._feedback_count(where, "false_positive")
        false_negative = self._feedback_count(where, "false_negative")
        rows = self.client.query(
            f"SELECT * FROM feedback WHERE {where} ORDER BY ts DESC LIMIT {int(latest_limit)}"
        )
        items = [self._row_to_feedback(row) for row in rows]
        return {
            "falsePositive": false_positive,
            "falseNegative": false_negative,
            "total": false_positive + false_negative,
            "items": items,
        }

    def put_windows(
        self,
        entity: str,
        windows: Iterable[WindowItem],
        uc: str,
        data_class: str,
    ) -> int:
        validate_data_class(data_class, "window dataClass")
        written = 0
        for window in windows:
            base_where = (
                f"entity = {sql_string(entity)} AND signal = {sql_string(window.signal)} "
                f"AND uc = {sql_string(uc)} AND ts = {sql_timestamp(window.window_start)}"
            )
            rows = self.client.query(f"SELECT count() AS n FROM windows WHERE {base_where}")
            exists = bool(rows and int(rows[0].get("n") or 0) > 0)
            if exists:
                sql = f"""
UPDATE windows SET window_end = {sql_timestamp(window.window_end)},
    features = {sql_string(compact_json(window.features))},
    event_id = {sql_string(window.event_id)}, data_class = {sql_string(data_class)}
WHERE {base_where}
"""
            else:
                sql = f"""
INSERT INTO windows (ts, entity, signal, uc, data_class, window_end, features, event_id)
VALUES ({sql_timestamp(window.window_start)}, {sql_string(entity)}, {sql_string(window.signal)},
        {sql_string(uc)}, {sql_string(data_class)}, {sql_timestamp(window.window_end)},
        {sql_string(compact_json(window.features))}, {sql_string(window.event_id)})
"""
            self.client.execute(sql)
            written += 1
        return written

    def get_windows(self, entity: str, uc: str | None = None) -> list[WindowSnapshot]:
        clauses = [f"entity = {sql_string(entity)}"]
        if uc:
            clauses.append(f"uc = {sql_string(uc)}")
        rows = self.client.query(
            "SELECT * FROM windows" + self._where("windows", clauses) + " ORDER BY ts ASC"
        )
        snapshots = [self._row_to_window(row) for row in rows]
        latest: dict[str, WindowSnapshot] = {}
        for snapshot in snapshots:
            current = latest.get(snapshot.signal)
            if current is None or snapshot.window_start >= current.window_start:
                latest[snapshot.signal] = snapshot
        return [latest[key] for key in sorted(latest)]

    def _load_baseline_lineage(self, base_where: str) -> _BaselineLineage:
        # The highest-version row is both the surviving historical high-water
        # mark and the only possible rare-event lineage source. Load it without
        # retention or data-class filtering; expiry and visibility are applied
        # to exactly this row when a later write asks to carry rare events.
        rows = self.client.query(
            "SELECT version, rare_events, data_class, ts FROM baselines"
            f" WHERE {base_where} ORDER BY version DESC LIMIT 1"
        )
        if not rows:
            return _BaselineLineage(0, None, [], None, None)
        row = rows[0]
        version = int(row["version"])
        return _BaselineLineage(
            latest_version=version,
            rare_version=version,
            rare_events=json.loads(row["rare_events"] or "[]"),
            rare_data_class=row.get("data_class"),
            rare_ts=_parse_row_time(row["ts"]),
        )

    def _carried_baseline_rare_events(
        self,
        lineage: _BaselineLineage,
        uc: str,
    ) -> list[dict[str, Any]]:
        if lineage.rare_version is None or lineage.rare_ts is None:
            return []
        if self._row_is_expired("baselines", uc, lineage.rare_data_class, lineage.rare_ts):
            return []
        if lineage.rare_data_class in {"public", "internal"}:
            return list(lineage.rare_events)
        raise ValueError(
            "omitted rareEvents would carry hidden baseline rare events; supply rareEvents explicitly"
        )

    def _wait_for_baseline_visibility(self, entity: str, signal: str, uc: str, version: int) -> None:
        sql = (
            "SELECT 1 FROM baselines WHERE "
            f"entity = {sql_string(entity)} AND signal = {sql_string(signal)} "
            f"AND uc = {sql_string(uc)} AND version = {int(version)} LIMIT 1"
        )
        deadline = time.monotonic() + self.baseline_visibility_timeout_seconds
        while True:
            try:
                if self.client.query(sql):
                    return
            except QuestDBError:
                pass
            if time.monotonic() >= deadline:
                raise QuestDBError("baseline insert was not read-visible before the timeout")
            time.sleep(WRITE_VISIBILITY_POLL_SECONDS)

    def put_baseline(
        self,
        entity: str,
        signal: str,
        baseline: BaselineWriteRequest,
        uc: str,
        data_class: str,
    ) -> BaselineRecord:
        validate_data_class(data_class, "baseline dataClass")
        with self._baseline_insert_lock:
            base_where = (
                f"entity = {sql_string(entity)} AND signal = {sql_string(signal)} AND uc = {sql_string(uc)}"
            )
            key = (entity, signal, uc)
            lineage = self._baseline_latest.get(key)
            if lineage is None:
                lineage = self._load_baseline_lineage(base_where)
            if baseline.version is None:
                version = lineage.latest_version + 1
            elif baseline.version <= lineage.latest_version:
                raise ValueError("baseline version must be greater than the latest stored version")
            else:
                version = baseline.version

            rare_events = baseline.rare_events
            if rare_events is None:
                rare_events = self._carried_baseline_rare_events(lineage, uc)

            sql = f"""
INSERT INTO baselines (ts, entity, signal, uc, data_class, version, status, parameters, rare_events)
VALUES ({sql_timestamp(baseline.version_time)}, {sql_string(entity)}, {sql_string(signal)},
        {sql_string(uc)}, {sql_string(data_class)}, {version}, {sql_string(baseline.status)},
        {sql_string(compact_json(baseline.parameters))}, {sql_string(compact_json(rare_events))})
"""
            self.client.execute(sql)
            self._baseline_latest[key] = _BaselineLineage(
                latest_version=version,
                rare_version=version,
                rare_events=list(rare_events),
                rare_data_class=data_class,
                rare_ts=baseline.version_time,
            )
            self._baseline_latest.move_to_end(key)
            while len(self._baseline_latest) > BASELINE_LINEAGE_CACHE_SIZE:
                self._baseline_latest.popitem(last=False)
            self._wait_for_baseline_visibility(entity, signal, uc, version)
            return BaselineRecord(
                entity=entity,
                signal=signal,
                uc=uc,
                dataClass=data_class,
                version=version,
                status=baseline.status,
                versionTime=baseline.version_time,
                parameters=baseline.parameters,
                rareEvents=rare_events,
            )

    def get_baseline(
        self,
        entity: str,
        signal: str,
        uc: str | None = None,
        version: int | None = None,
        status: str | None = None,
    ) -> BaselineRecord | None:
        clauses = [f"entity = {sql_string(entity)}", f"signal = {sql_string(signal)}"]
        if uc:
            clauses.append(f"uc = {sql_string(uc)}")
        if version is not None:
            clauses.append(f"version = {int(version)}")
        if status:
            clauses.append(f"status = {sql_string(status)}")
        rows = self.client.query(
            "SELECT * FROM baselines" + self._where("baselines", clauses) + " ORDER BY version DESC LIMIT 1"
        )
        return self._row_to_baseline(rows[0]) if rows else None

    def search_windows(
        self,
        entity: str,
        from_time: datetime,
        to_time: datetime,
        uc: str | None = None,
        limit: int | None = None,
    ) -> list[WindowSnapshot]:
        """Window snapshots overlapping [from_time, to_time] for one entity, oldest first."""
        clauses = [
            f"entity = {sql_string(entity)}",
            f"ts <= {sql_timestamp(to_time)}",
            f"window_end >= {sql_timestamp(from_time)}",
        ]
        if uc:
            clauses.append(f"uc = {sql_string(uc)}")
        sql = "SELECT * FROM windows" + self._where("windows", clauses) + " ORDER BY ts ASC"
        if limit is not None:
            sql += f" LIMIT {int(limit)}"
        return [self._row_to_window(row) for row in self.client.query(sql)]

    @staticmethod
    def _and_where(where: str, clause: str) -> str:
        return where + " AND " + clause if where else " WHERE " + clause

    @staticmethod
    def _keyset_clause(timestamp: datetime, row_id: str, id_column: str) -> str:
        ts = sql_timestamp(timestamp)
        row_id_sql = sql_string(row_id)
        return f"(ts > {ts} OR (ts = {ts} AND {id_column} > {row_id_sql}))"

    def iter_search_alerts(
        self,
        entity: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        rule: str | None = None,
        priority: str | None = None,
        uc: str | None = None,
        limit: int | None = None,
    ):
        """Yield alert rows in keyset pages, never one unbounded QuestDB response."""
        remaining = limit
        cursor: tuple[datetime, str] | None = None
        while remaining is None or remaining > 0:
            page_size = QUERY_PAGE_SIZE if remaining is None else min(QUERY_PAGE_SIZE, remaining)
            where = self._alert_where(entity, from_time, to_time, rule, priority, uc)
            if cursor is not None:
                where = self._and_where(where, self._keyset_clause(cursor[0], cursor[1], "stix_id"))
            rows = self.client.query(
                f"SELECT * FROM alerts{where} ORDER BY ts ASC, stix_id ASC LIMIT {page_size}"
            )
            if not rows:
                return
            for row in rows:
                item = self._row_to_alert(row)
                cursor = (item.timestamp, item.stix_id)
                yield item
            if remaining is not None:
                remaining -= len(rows)
            if len(rows) < page_size:
                return

    def search_alerts(
        self,
        entity: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        rule: str | None = None,
        priority: str | None = None,
        uc: str | None = None,
        limit: int | None = None,
    ) -> list[AlertRecord]:
        return list(self.iter_search_alerts(entity, from_time, to_time, rule, priority, uc, limit))

    def get_alert(self, stix_id: str, include_sensitive: bool = False) -> AlertRecord | None:
        rows = self.client.query(
            "SELECT * FROM alerts"
            + self._where("alerts", [f"stix_id = {sql_string(stix_id)}"], include_sensitive)
            + " ORDER BY ts ASC LIMIT 1"
        )
        return self._row_to_alert(rows[0]) if rows else None

    def related_alerts(
        self, stix_id: str, window_seconds: int, limit: int = RELATED_ALERTS_DEFAULT_LIMIT
    ) -> tuple[list[AlertRecord], int]:
        source = self.get_alert(stix_id)
        if source is None:
            raise KeyError(stix_id)
        endpoints = {value for value in (source.src, source.dst) if value}
        if not endpoints:
            return [], 0
        start = source.timestamp - timedelta(seconds=window_seconds)
        end = source.timestamp + timedelta(seconds=window_seconds)
        endpoint_list = ", ".join(sql_string(value) for value in sorted(endpoints))
        clauses = [
            f"ts >= {sql_timestamp(start)}",
            f"ts <= {sql_timestamp(end)}",
            f"(src IN ({endpoint_list}) OR dst IN ({endpoint_list}))",
            f"stix_id != {sql_string(source.stix_id)}",
            f"uc = {sql_string(source.uc)}",
        ]
        where = self._where("alerts", clauses)
        count_rows = self.client.query(f"SELECT count() AS n FROM alerts{where}")
        total = int(count_rows[0]["n"]) if count_rows else 0
        rows = self.client.query(
            f"SELECT * FROM alerts{where} ORDER BY ts DESC, stix_id DESC LIMIT {int(limit)}"
        )
        return [self._row_to_alert(row) for row in reversed(rows)], total

    def iter_search_detections(
        self,
        entity: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        label: str | None = None,
        uc: str | None = None,
        limit: int | None = None,
    ):
        """Yield detection rows in keyset pages, never one unbounded QuestDB response."""
        remaining = limit
        cursor: tuple[datetime, str] | None = None
        while remaining is None or remaining > 0:
            clauses: list[str] = []
            if entity:
                clauses.append(f"entity = {sql_string(entity)}")
            if from_time:
                clauses.append(f"ts >= {sql_timestamp(from_time)}")
            if to_time:
                clauses.append(f"ts <= {sql_timestamp(to_time)}")
            if label:
                clauses.append(f"label = {sql_string(label)}")
            if uc:
                clauses.append(f"uc = {sql_string(uc)}")
            page_size = QUERY_PAGE_SIZE if remaining is None else min(QUERY_PAGE_SIZE, remaining)
            where = self._where("detections", clauses)
            if cursor is not None:
                where = self._and_where(where, self._keyset_clause(cursor[0], cursor[1], "event_id"))
            rows = self.client.query(
                "SELECT * FROM detections" + where + f" ORDER BY ts ASC, event_id ASC LIMIT {page_size}"
            )
            if not rows:
                return
            for row in rows:
                item = self._row_to_detection(row)
                cursor = (item.timestamp, item.event_id)
                yield item
            if remaining is not None:
                remaining -= len(rows)
            if len(rows) < page_size:
                return

    def search_detections(
        self,
        entity: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        label: str | None = None,
        uc: str | None = None,
        limit: int | None = None,
    ) -> list[DetectionRecord]:
        return list(self.iter_search_detections(entity, from_time, to_time, label, uc, limit))

    def alert_stats(
        self,
        bucket: str,
        groups: list[str],
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        uc: str | None = None,
    ) -> list[dict[str, Any]]:
        if bucket not in {"minute", "hour", "day"}:
            raise ValueError("bucket must be minute, hour or day")
        allowed = {"rule": "rule_id", "priority": "priority", "uc": "uc"}
        if not groups or any(group not in allowed for group in groups):
            raise ValueError("group must contain only rule, priority and uc")

        bucket_units = {"minute": "1m", "hour": "1h", "day": "1d"}
        group_columns = list(dict.fromkeys(allowed[group] for group in groups))
        group_sql = ", ".join(group_columns)
        rows = self.client.query(
            f"SELECT timestamp_floor('{bucket_units[bucket]}', ts) AS bucket, {group_sql}, count() AS n, "
            "min(ts) AS first_ts FROM alerts"
            + self._alert_where(None, from_time, to_time, None, None, uc)
            + f" GROUP BY bucket, {group_sql} ORDER BY bucket ASC, first_ts ASC"
        )

        items = []
        for row in rows:
            item: dict[str, Any] = {
                "bucket": format_datetime(_parse_row_time(row["bucket"])),
                "count": int(row["n"]),
            }
            item.update({group: row.get(allowed[group]) for group in groups})
            items.append(item)
        return items

    def _alert_where(
        self,
        entity: str | None,
        from_time: datetime | None,
        to_time: datetime | None,
        rule: str | None,
        priority: str | None,
        uc: str | None,
        include_sensitive: bool = False,
    ) -> str:
        clauses: list[str] = []
        if entity:
            entity_sql = sql_string(entity)
            clauses.append(f"(src = {entity_sql} OR dst = {entity_sql})")
        if from_time:
            clauses.append(f"ts >= {sql_timestamp(from_time)}")
        if to_time:
            clauses.append(f"ts <= {sql_timestamp(to_time)}")
        if rule:
            clauses.append(f"rule_id = {sql_string(rule)}")
        if priority:
            clauses.append(f"priority = {sql_string(priority)}")
        if uc:
            clauses.append(f"uc = {sql_string(uc)}")
        return self._where("alerts", clauses, include_sensitive)

    def _row_to_alert(self, row: dict[str, Any]) -> AlertRecord:
        return AlertRecord(
            stixId=row["stix_id"],
            timestamp=_parse_row_time(row["ts"]),
            ruleId=row["rule_id"],
            priority=row["priority"],
            src=row.get("src"),
            dst=row.get("dst"),
            uc=row["uc"],
            dataClass=row["data_class"],
            bundle=json.loads(row["payload"]),
        )

    def _row_to_detection(self, row: dict[str, Any]) -> DetectionRecord:
        return DetectionRecord(
            eventId=row["event_id"],
            detectionId=row["detection_id"],
            timestamp=_parse_row_time(row["ts"]),
            label=row["label"],
            confidence=float(row["confidence"]),
            entity=row["entity"],
            uc=row["uc"],
            dataClass=row["data_class"],
            payload=json.loads(row["payload"]),
        )

    def _row_to_feedback(self, row: dict[str, Any]) -> FeedbackRecord:
        return FeedbackRecord(
            feedbackId=row["feedback_id"],
            timestamp=_parse_row_time(row["ts"]),
            type=row["type"],
            alertId=row.get("alert_id"),
            ruleId=row.get("rule_id"),
            uc=row["uc"],
            dataClass=row["data_class"],
            reason=row.get("reason"),
            evidenceRef=row.get("evidence_ref"),
            payload=json.loads(row["payload"]),
        )

    def _row_to_baseline(self, row: dict[str, Any]) -> BaselineRecord:
        return BaselineRecord(
            entity=row["entity"],
            signal=row["signal"],
            uc=row["uc"],
            dataClass=row["data_class"],
            version=int(row["version"]),
            status=row["status"],
            versionTime=_parse_row_time(row["ts"]),
            parameters=json.loads(row["parameters"]),
            rareEvents=json.loads(row["rare_events"] or "[]"),
        )

    def _row_to_window(self, row: dict[str, Any]) -> WindowSnapshot:
        return WindowSnapshot(
            signal=row["signal"],
            windowStart=_parse_row_time(row["ts"]),
            windowEnd=_parse_row_time(row["window_end"]),
            features=json.loads(row["features"]),
            eventId=row.get("event_id"),
            uc=row["uc"],
            dataClass=row["data_class"],
        )


def floor_time(value: datetime, bucket: str) -> datetime:
    value = value.astimezone(UTC)
    if bucket == "minute":
        return value.replace(second=0, microsecond=0)
    if bucket == "hour":
        return value.replace(minute=0, second=0, microsecond=0)
    if bucket == "day":
        return value.replace(hour=0, minute=0, second=0, microsecond=0)
    raise ValueError("unsupported bucket")
