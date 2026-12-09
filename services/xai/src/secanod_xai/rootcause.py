from __future__ import annotations

from .models import Alert, EvidenceBundle, EvidenceItem, RootCause

_RULE_CAUSES: dict[str, tuple[str, str]] = {
    "4": (
        "mitm",
        "ARP replies conflict for the same IPv4 address, which is consistent with ARP cache poisoning for a man-in-the-middle position.",
    ),
    "5": (
        "mitm",
        "ARP replies conflict for the same IPv4 address, which is consistent with ARP cache poisoning for a man-in-the-middle position.",
    ),
    "20": (
        "icmp-redirect",
        "Repeated ICMP redirect messages indicate redirect injection or a redirect flood; in the D1 scenario this is evidence on the man-in-the-middle path rather than the primary flood cause.",
    ),
    "44": ("reconnaissance", "TCP ACK packets to different ports indicate scanning or reconnaissance."),
    "56": (
        "connection-flood",
        "Repeated half-open TCP connection setup attempts indicate a connection flood.",
    ),
    "230": ("heartbeat-flood", "An OCPP charge-point session sends Heartbeat calls at a flood rate."),
    "231": (
        "charging-profile-manipulation",
        "An OCPP SetChargingProfile message carries a charging limit above the site maximum, indicating charging-profile manipulation or false data injection.",
    ),
}

# HTTP status values that evidence a rejected session establishment.
_REJECTION_STATUS_VALUES = {"401", "403", "404"}
# Key fragments of explicit session-establishment outcome fields: OCPP
# BootNotification/registration results or WebSocket handshake results.
# Ordinary OCPP operation statuses (for example a rejected
# RemoteStartTransaction inside an established session) are not session
# establishment and must not trigger the refinement.
_SESSION_ESTABLISHMENT_KEY_TERMS = ("bootnotification", "registration", "handshake")
# Affirmative rejection outcomes of session establishment. Non-rejected or
# negated outcomes ("accepted", "pending", "not rejected", false) never match.
_REJECTION_OUTCOME_VALUES = {"rejected", "denied", "refused", "unauthorised", "unauthorized", "forbidden"}


def _is_session_establishment_key(key: str) -> bool:
    compact = "".join(character for character in key.lower() if character.isalpha())
    return any(term in compact for term in _SESSION_ESTABLISHMENT_KEY_TERMS)


class TemporalRootCauseAnalyser:
    def analyse(self, alert: Alert, evidence: EvidenceBundle) -> RootCause:
        candidates = self._candidates(evidence.items)
        if candidates:
            timestamp, item, label, base_summary = min(
                candidates,
                key=lambda candidate: (
                    candidate[0] is None,
                    candidate[0] if candidate[0] is not None else 0,
                    candidate[1].evidence_id,
                ),
            )
            label, summary = self._refine(label, base_summary, evidence.items, alert)
            return RootCause(
                event=item.evidence_id,
                confidence=alert.confidence if alert.confidence is not None else None,
                method="temporal",
                label=label,
                summary=f"{summary} [{item.evidence_id}]",
            )

        if alert.label:
            label = alert.label.lower().replace("_", "-").replace(" ", "-")
            item = evidence.items[0]
            return RootCause(
                event=item.evidence_id,
                confidence=alert.confidence,
                method="temporal",
                label=label,
                summary=f"The detection label is {alert.label}; the contributing indicators are the available evidence. [{item.evidence_id}]",
            )

        item = evidence.items[0]
        return RootCause(
            event=item.evidence_id,
            confidence=None,
            method="temporal",
            label="unknown",
            summary=f"The catalogue has no cause for this rule; the earliest available evidence is the alert itself. [{item.evidence_id}]",
        )

    @staticmethod
    def _candidates(items: tuple[EvidenceItem, ...]) -> list[tuple[float | None, EvidenceItem, str, str]]:
        best_by_rule: dict[str, tuple[float | None, EvidenceItem, str, str]] = {}
        for item in items:
            if item.rule_id not in _RULE_CAUSES or item.evidence_type == "rule-metadata":
                continue
            label, summary = _RULE_CAUSES[str(item.rule_id)]
            candidate = (item.timestamp, item, label, summary)
            previous = best_by_rule.get(str(item.rule_id))
            if previous is None or (
                item.timestamp is not None and (previous[0] is None or item.timestamp < previous[0])
            ):
                best_by_rule[str(item.rule_id)] = candidate
        return list(best_by_rule.values())

    @staticmethod
    def _has_rejected_session_evidence(items: tuple[EvidenceItem, ...]) -> bool:
        """True when an actual alert trace shows rejected session establishment.

        Only real trace/indicator evidence counts; fixed rule-metadata and
        explanatory summaries are excluded so catalogue text that merely
        mentions OCPP/WebSocket cannot trigger the refinement. A bare protocol
        mention is not enough either: UC5 traffic is OCPP/WebSocket by design,
        so the evidence must show the rejection itself — an HTTP 401/403/404
        status on the session, or an explicit session-establishment outcome
        field (OCPP BootNotification/registration or WebSocket handshake) with
        an affirmative rejection value. Rejection text anywhere else, such as
        an ordinary OCPP operation status, does not count.
        """
        for item in items:
            if item.evidence_type not in {"rule-trace", "related-rule-trace", "indicator"}:
                continue
            for key, value in item.attributes.items():
                if key.lower().startswith("http.status") and str(value).strip() in _REJECTION_STATUS_VALUES:
                    return True
                if (
                    _is_session_establishment_key(str(key))
                    and str(value).strip().lower() in _REJECTION_OUTCOME_VALUES
                ):
                    return True
        return False

    def _refine(
        self,
        label: str,
        base_summary: str,
        items: tuple[EvidenceItem, ...],
        alert: Alert,
    ) -> tuple[str, str]:
        rule_ids = {str(item.rule_id) for item in items if item.rule_id is not None}
        if label in {"mitm", "icmp-redirect"} and ({"4", "5"} & rule_ids or "20" in rule_ids):
            mechanisms: list[str] = []
            if {"4", "5"} & rule_ids:
                mechanisms.append("ARP conflict")
            if "20" in rule_ids:
                mechanisms.append("ICMP redirect")
            joined = " and ".join(mechanisms) if mechanisms else "ARP/ICMP redirect"
            return (
                "mitm",
                f"Man-in-the-middle interference is the likely initial cause: {joined} evidence appears before or with the application-layer effect. {base_summary}",
            )
        if (
            label == "connection-flood"
            and str(alert.rule_id or "") == "56"
            and self._has_rejected_session_evidence(items)
        ):
            return (
                "unauthorised-access-connection-flood",
                "Unauthorised access attempts are the likely cause of the connection flood: the evidence includes rejected OCPP/WebSocket session establishment and repeated TCP connection attempts.",
            )
        return label, base_summary
