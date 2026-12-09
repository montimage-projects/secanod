from __future__ import annotations

import json
import queue
import sys
import threading
from collections import deque
from collections.abc import Iterable
from dataclasses import replace
from typing import Any

import httpx

from .bus import InMemoryBus, KafkaPublisher, Publisher
from .config import XAIConfig
from .event_store import EventStoreClient
from .evidence import EvidenceBuilder, InMemoryAlertIndex, RuleCatalogue, SequencedAlertIndexView
from .intake import parse_message
from .llm import ExternalLLMRefused, LLMGenerator, LLMOutputError
from .models import Alert
from .playbooks import PlaybookCatalogue, PlaybookMapper
from .policy import ElementPolicy
from .report import build_report, degrade_report, report_size_bytes
from .rootcause import TemporalRootCauseAnalyser
from .template_generator import TemplateGenerator


class ReportPublishError(RuntimeError):
    pass


def _is_size_error(exc: BaseException) -> bool:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        text = str(current).lower().replace("_", " ")
        if "size too large" in text or "message too large" in text:
            return True
        current = current.__cause__ or current.__context__
    return False


class XaiService:
    def __init__(self, config: XAIConfig, publisher: Publisher | None = None):
        self.config = config
        self.catalogue = RuleCatalogue(config.rule_catalogue_path)
        self.policy = ElementPolicy(config.element_policy_path)
        event_store = EventStoreClient(config.event_store) if config.event_store.base_url else None
        self.evidence_builder = EvidenceBuilder(
            self.catalogue,
            config.related_window_seconds,
            event_store,
            related_alert_limit=config.related_alert_limit,
        )
        self.root_cause_analyser = TemporalRootCauseAnalyser()
        self.playbook_mapper = PlaybookMapper(
            PlaybookCatalogue(config.playbook_catalogue_path), self.catalogue
        )
        self.template_generator = TemplateGenerator(self.catalogue, self.playbook_mapper)
        self.llm_generator = LLMGenerator(config.llm)
        self.publisher = publisher or InMemoryBus()
        self._state_lock = threading.Lock()
        self._llm_request_semaphore = threading.BoundedSemaphore(config.llm.max_concurrent_requests)
        self.failure_count = 0
        self.degraded_report_count = 0
        self.failures: list[dict[str, str]] = []

    def process_alert(self, alert: Alert, index: InMemoryAlertIndex | None = None) -> dict[str, Any]:
        try:
            return self._process_alert(alert, index)
        except Exception as exc:
            with self._state_lock:
                self.failure_count += 1
                self.failures.append({"alert_id": alert.alert_id, "error": str(exc)})
            print(
                f"secanod-xai: alert failure {alert.alert_id}: {exc} (failures: {self.failure_count})",
                file=sys.stderr,
            )
            raise

    def _process_alert(self, alert: Alert, index: InMemoryAlertIndex | None = None) -> dict[str, Any]:
        index = index or InMemoryAlertIndex([alert])
        index.add(alert)
        evidence = self.evidence_builder.build(alert, index)
        root_cause = self.root_cause_analyser.analyse(alert, evidence)
        enabled = self.policy.enabled(alert)
        playbook_match = self.playbook_mapper.map(alert)
        if playbook_match.playbook_ref is None and playbook_match.reason_if_none:
            print(
                f"secanod-xai: playbook absent for {alert.alert_id}: {playbook_match.reason_if_none}",
                file=sys.stderr,
            )
        elements = self.template_generator.generate(alert, evidence, root_cause, enabled)

        mode = "template"
        model = {"name": "template-generator", "version": "poc"}
        fallback_reason: str | None = None
        if self.config.mode == "llm":
            try:
                with self._llm_request_semaphore:
                    llm_elements = self.llm_generator.generate(alert, evidence, elements, root_cause)
                llm_root_summary = llm_elements.pop("_llmRootCauseSummary", None)
                if isinstance(llm_root_summary, str):
                    root_cause = replace(root_cause, summary=llm_root_summary)
                elements = self._apply_policy(elements, llm_elements, enabled)
                mode = "llm"
                model = {"name": self.config.llm.model, "version": "on-prem-endpoint"}
            except (ExternalLLMRefused, LLMOutputError, httpx.HTTPError, json.JSONDecodeError) as exc:
                fallback_reason = f"template fallback after LLM failure: {exc}"

        report = build_report(
            alert=alert,
            evidence=evidence,
            root_cause=root_cause,
            elements=elements,
            mode=mode,
            config=self.config,
            model=model,
            fallback_reason=fallback_reason,
        )
        return self._publish_report(report)

    def _produce_report(self, report: dict[str, Any]) -> None:
        self.publisher.publish(
            self.config.kafka.xai_topic,
            report,
            key=report["payload"]["reportId"],
        )
        confirm_delivery = getattr(self.publisher, "confirm_delivery", None)
        if callable(confirm_delivery):
            confirm_delivery()

    def _publish_report(self, report: dict[str, Any]) -> dict[str, Any]:
        max_bytes = self.config.report_max_bytes
        candidate = report
        degraded = False
        if report_size_bytes(report) > max_bytes:
            candidate = degrade_report(report, max_bytes)
            degraded = True
        try:
            self._produce_report(candidate)
        except Exception as exc:
            if not _is_size_error(exc):
                raise ReportPublishError(f"unable to publish XAI report: {exc}") from exc
            if not degraded:
                candidate = degrade_report(report, max_bytes)
            if report_size_bytes(candidate) > max_bytes:
                raise ReportPublishError(
                    f"report remains larger than {max_bytes} bytes after degradation"
                ) from exc
            try:
                self._produce_report(candidate)
            except Exception as retry_exc:
                raise ReportPublishError(f"unable to publish degraded XAI report: {retry_exc}") from retry_exc
            degraded = True
        if degraded:
            with self._state_lock:
                self.degraded_report_count += 1
        return candidate

    @staticmethod
    def _apply_policy(
        template_elements: dict[str, object],
        llm_elements: dict[str, object],
        enabled: dict[str, bool],
    ) -> dict[str, object]:
        merged: dict[str, object] = {}
        for element, is_enabled in enabled.items():
            if not is_enabled:
                continue
            merged[element] = llm_elements.get(element, template_elements.get(element))
        return {key: value for key, value in merged.items() if value is not None}

    def process_alerts(self, alerts: Iterable[Alert]) -> list[dict[str, Any]]:
        alert_list = list(alerts)
        index = InMemoryAlertIndex(alert_list)
        reports = [self.process_alert(alert, index) for alert in alert_list]
        flush = getattr(self.publisher, "flush", None)
        if callable(flush):
            flush()
        return reports


def _commit_position(message: object) -> tuple[tuple[object, object], int] | None:
    try:
        topic = message.topic()
        partition = message.partition()
        offset = message.offset()
    except (AttributeError, TypeError):
        return None
    if topic is None or partition is None or offset is None:
        return None
    return (topic, partition), int(offset)


def coalesced_commit_messages(messages: list[object]) -> list[object]:
    """Keep only the newest completed message for each topic partition."""
    latest: dict[tuple[object, object], tuple[int, object]] = {}
    unpositioned: list[object] = []
    for completed in messages:
        position = _commit_position(completed)
        if position is None:
            unpositioned.append(completed)
            continue
        key, offset = position
        if key not in latest or offset >= latest[key][0]:
            latest[key] = (offset, completed)
    return unpositioned + [item[1] for item in latest.values()]


class KafkaOffsetTracker:
    """Track contiguous successful input positions for safe cumulative Kafka commits."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._states: dict[tuple[object, object], dict[str, object]] = {}

    def observe(self, message: object) -> None:
        position = _commit_position(message)
        if position is None:
            return
        key, offset = position
        with self._lock:
            self._states.setdefault(key, {"next": offset, "successful": {}, "failed": False})

    def record_failure(self, message: object) -> None:
        position = _commit_position(message)
        if position is None:
            return
        key, offset = position
        with self._lock:
            state = self._states.setdefault(key, {"next": offset, "successful": {}, "failed": False})
            state["failed"] = True
            successful = state["successful"]
            assert isinstance(successful, dict)
            successful.clear()

    def record_success(self, message: object) -> object | None:
        position = _commit_position(message)
        if position is None:
            return message
        key, offset = position
        with self._lock:
            state = self._states.setdefault(key, {"next": offset, "successful": {}, "failed": False})
            if state["failed"]:
                return None
            next_offset = int(state["next"])
            if offset < next_offset:
                return None
            successful = state["successful"]
            assert isinstance(successful, dict)
            successful[offset] = message
            newest = None
            while next_offset in successful:
                newest = successful.pop(next_offset)
                next_offset += 1
            state["next"] = next_offset
            return newest


def run_kafka_service(config: XAIConfig) -> None:
    from confluent_kafka import Consumer

    def commit_callback(err, partitions) -> None:
        if err is not None:
            print(f"secanod-xai: kafka offset commit error: {err} ({partitions})", file=sys.stderr)

    consumer = Consumer(
        {
            "bootstrap.servers": config.kafka.bootstrap_servers,
            "group.id": config.kafka.group_id,
            "auto.offset.reset": "earliest",
            "enable.auto.commit": False,
            "on_commit": commit_callback,
        }
    )
    consumer.subscribe([config.kafka.rule_alerts_topic, config.kafka.detections_topic])
    publisher = KafkaPublisher(config.kafka.bootstrap_servers)
    service = XaiService(config, publisher=publisher)
    index = InMemoryAlertIndex()
    work_queue: queue.Queue[object] = queue.Queue(maxsize=config.kafka.processing_queue_size)
    completed_messages: queue.Queue[object] = queue.Queue()
    stop_work = object()
    offset_tracker = KafkaOffsetTracker()
    parse_condition = threading.Condition()
    parsed_sequences: set[int] = set()
    next_visibility_sequence = 0

    def mark_input_parsed(sequence: int) -> None:
        nonlocal next_visibility_sequence
        with parse_condition:
            parsed_sequences.add(sequence)
            while next_visibility_sequence in parsed_sequences:
                parsed_sequences.remove(next_visibility_sequence)
                next_visibility_sequence += 1
            parse_condition.notify_all()

    def wait_input_visible(sequence: int) -> None:
        with parse_condition:
            while next_visibility_sequence < sequence:
                parse_condition.wait()

    def mark_success(message: object) -> None:
        commitable = offset_tracker.record_success(message)
        if commitable is not None:
            completed_messages.put(commitable)

    def worker() -> None:
        while True:
            work_item = work_queue.get()
            if work_item is stop_work:
                work_queue.task_done()
                return
            sequence, message = work_item
            try:
                try:
                    decoded = json.loads(message.value().decode("utf-8"))
                    alert = parse_message(decoded, config.uc)
                    index.add(alert, sequence=sequence)
                except Exception as exc:
                    print(
                        f"secanod-xai: dropped message on {message.topic()}: malformed input: {exc}",
                        file=sys.stderr,
                    )
                    mark_success(message)
                    continue
                finally:
                    mark_input_parsed(sequence)
                try:
                    wait_input_visible(sequence)
                    service.process_alert(alert, SequencedAlertIndexView(index, sequence))
                except Exception as exc:
                    print(
                        f"secanod-xai: uncommitted report-processing failure on {message.topic()}: {exc}; "
                        f"alert failures: {service.failure_count}",
                        file=sys.stderr,
                    )
                    offset_tracker.record_failure(message)
                    continue
                mark_success(message)
            finally:
                work_queue.task_done()

    def drain_completed_commits() -> None:
        completed: list[object] = []
        while True:
            try:
                completed.append(completed_messages.get_nowait())
            except queue.Empty:
                break
        for message in coalesced_commit_messages(completed):
            try:
                consumer.commit(message=message, asynchronous=True)
            except Exception as exc:
                print(
                    f"secanod-xai: offset commit failed on {message.topic()}: {exc}",
                    file=sys.stderr,
                )

    worker_threads = [
        threading.Thread(
            target=worker,
            name=f"secanod-xai-kafka-worker-{worker_number}",
            daemon=True,
        )
        for worker_number in range(1, config.kafka.report_workers + 1)
    ]
    for worker_thread in worker_threads:
        worker_thread.start()
    pending_messages: deque[tuple[int, object]] = deque()
    next_input_sequence = 0
    paused = False
    paused_assignment_key: frozenset[tuple[object, object]] | None = None
    try:
        while True:
            drain_completed_commits()
            message = consumer.poll(0.1 if pending_messages else 1.0)
            if message is None:
                pass
            elif message.error():
                print(f"secanod-xai: kafka error: {message.error()}", file=sys.stderr)
            else:
                offset_tracker.observe(message)
                pending_messages.append((next_input_sequence, message))
                next_input_sequence += 1

            while pending_messages:
                try:
                    work_queue.put_nowait(pending_messages[0])
                except queue.Full:
                    break
                pending_messages.popleft()

            assignment = consumer.assignment()
            assignment_key = frozenset((partition.topic, partition.partition) for partition in assignment)
            if not assignment:
                paused_assignment_key = None
            if pending_messages and assignment:
                if not paused or paused_assignment_key != assignment_key:
                    consumer.pause(assignment)
                    paused = True
                    paused_assignment_key = assignment_key
            elif not pending_messages and paused and assignment:
                consumer.resume(assignment)
                paused = False
                paused_assignment_key = None
    except KeyboardInterrupt:
        pass
    finally:
        try:
            while pending_messages:
                try:
                    work_queue.put(pending_messages[0], timeout=0.1)
                except queue.Full:
                    continue
                pending_messages.popleft()
            work_queue.join()
        except KeyboardInterrupt:
            print("secanod-xai: forced shutdown before Kafka worker drained", file=sys.stderr)
        else:
            for _ in worker_threads:
                work_queue.put(stop_work)
            for worker_thread in worker_threads:
                worker_thread.join()
            drain_completed_commits()
        consumer.close()
