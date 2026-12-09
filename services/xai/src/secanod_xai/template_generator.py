from __future__ import annotations

from .evidence import RuleCatalogue
from .models import Alert, EvidenceBundle, RootCause
from .playbooks import PlaybookMapper


def _refs(*ids: str) -> str:
    return "[" + ", ".join(dict.fromkeys(ids)) + "]"


class TemplateGenerator:
    def __init__(self, catalogue: RuleCatalogue, playbook_mapper: PlaybookMapper):
        self.catalogue = catalogue
        self.playbook_mapper = playbook_mapper

    def generate(
        self,
        alert: Alert,
        evidence: EvidenceBundle,
        root_cause: RootCause,
        enabled: dict[str, bool],
    ) -> dict[str, object]:
        first = evidence.items[0]
        signal_items = tuple(
            item
            for item in evidence.items
            if item.evidence_type in {"rule-trace", "related-rule-trace", "indicator"}
        ) or (first,)

        if alert.kind.value == "rule-alert":
            metadata = self.catalogue.get(alert.rule_id)
            what = (
                f"MMT-security rule {alert.rule_id} detected: {alert.rule_description or metadata.get('description')} "
                f"{_refs(first.evidence_id)}"
            )
            why = (
                f"{metadata.get('meaning')} Typical cause: {metadata.get('typical_cause')} "
                f"Root-cause assessment: {root_cause.summary}"
            )
            next_text = f"{metadata.get('next_step')} {_refs(first.evidence_id)}"
        else:
            indicator_text = (
                ", ".join(indicator.signal for indicator in alert.indicators) or "the detection evidence"
            )
            what = (
                f"The LLM Detection Engine classified activity as {alert.label} with priority {alert.priority} "
                f"{_refs(first.evidence_id)}"
            )
            why = (
                f"The detection is supported by {indicator_text}. Root-cause assessment: {root_cause.summary}"
            )
            next_text = (
                "Inspect the contributing indicators and the referenced rule alerts before changing network policy "
                f"{_refs(first.evidence_id)}"
            )

        signals = [
            {
                "name": item.evidence_type,
                "evidenceId": item.evidence_id,
                "summary": item.summary,
            }
            for item in signal_items
        ]

        elements: dict[str, object] = {}
        if enabled.get("what", True):
            elements["what"] = what
        if enabled.get("whyItMatters", True):
            elements["whyItMatters"] = why
        if enabled.get("signals", True):
            elements["signals"] = signals
        if enabled.get("relatedAlerts", True):
            elements["relatedAlerts"] = list(evidence.related_alert_ids)
        if enabled.get("nextStep", True):
            playbook = self.playbook_mapper.map(alert)
            elements["nextStep"] = {
                "text": next_text,
                "playbookRef": playbook.playbook_ref,
                "reasonIfNone": playbook.reason_if_none,
            }
        return elements
