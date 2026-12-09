"""Canonical T2 label taxonomy shared by the live prompt and scope filtering.

Issue #34 (G12-10): free-text ``label`` values from the live endpoint broke
scope filtering because paraphrases such as ``heartbeat_flooding`` did not
substring-match the configured threat class ``dos_flooding_heartbeat`` and were
silently dropped. The live prompt enumerates the documented taxonomy below plus
operator-configured custom classes, and every assessment label is mapped back
onto a canonical value before scope filtering so semantically equivalent
wording cannot lose a detection. Labels outside that effective taxonomy are
mapped to ``unknown`` and flagged by the pipeline; they are never silently
dropped.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

# Documented POC threat taxonomy: the golden-dataset class labels
# (data/golden/v0/*.csv) plus the aliases docs/poc-report.md and validation
# runs recorded for the same classes. Values are the canonical labels emitted
# by detections; keys stay aligned with the mock client and scope profiles.
THREAT_LABELS: dict[str, tuple[str, ...]] = {
    "cyberattack_ocpp16_dos_flooding_heartbeat": (
        "dos_flooding_heartbeat",
        "heartbeat_flooding",
        "heartbeat_flood",
        "ocpp_heartbeat_flooding",
        "heartbeat_dos",
        "flooding_heartbeat",
        "dos_heartbeat",
    ),
    "cyberattack_ocpp16_fdi_chargingprofile": (
        "fdi_chargingprofile",
        "chargingprofile",
        "charging_profile",
        "setchargingprofile",
    ),
    "cyberattack_ocpp16_doc_idtag": (
        "doc_idtag",
        "idtag",
        "id_tag",
        "credentials",
        "credential",
    ),
    "cyberattack_ocpp16_unauthorized_access": ("unauthorized_access", "unauthorized"),
}

UNKNOWN_LABEL = "unknown"
BENIGN_LABEL: str = "benign"
BENIGN_ALIASES: tuple[str, ...] = ("benign", "normal", "no_attack", "no_anomaly")
_NEGATION_OR_BENIGN_TOKENS = frozenset({"not", "no", "never", "without", "non", "benign", "normal"})


def _token(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")


def _token_in_text(token: str, text: str) -> bool:
    return f"_{token}_" in f"_{text}_"


# Ordered so the more specific classes win when several keywords match.
_TAXONOMY_TOKENS: tuple[tuple[str, str], ...] = tuple(
    (canonical, token)
    for canonical, aliases in THREAT_LABELS.items()
    for token in (_token(canonical), *(_token(alias) for alias in aliases))
    if token
)
_BENIGN_TOKENS = frozenset({_token(item) for item in BENIGN_ALIASES} | {_token(BENIGN_LABEL)})


@dataclass(frozen=True)
class LabelMapping:
    """Result of mapping one raw assessment label onto the taxonomy."""

    canonical: str
    original: str
    in_taxonomy: bool
    """True when the raw label mapped onto a documented or configured threat class."""
    recognized: bool
    """True when the raw label is itself part of the effective prompt vocabulary
    (a threat class, a benign alias, or ``unknown``). Free text that merely
    falls back to ``unknown`` is *not* recognized and is flagged by callers."""

    @property
    def benign(self) -> bool:
        return self.canonical == BENIGN_LABEL

    @property
    def changed(self) -> bool:
        return self.canonical != self.original


_RECOGNIZED_VOCABULARY = frozenset(
    {_token(item) for item in (*THREAT_LABELS, *BENIGN_ALIASES, BENIGN_LABEL, UNKNOWN_LABEL)}
)


def _exact_documented_label(normalized: str) -> str | None:
    """Exact canonical or documented-alias match, without paraphrase inference."""
    if normalized in THREAT_LABELS:
        return normalized
    for canonical, token in _TAXONOMY_TOKENS:
        if normalized == token:
            return canonical
    return None


def _documented_paraphrase_matches(normalized: str) -> list[str]:
    """Documented classes whose wording appears in normalized free text."""
    matches: list[str] = []
    for canonical, token in _TAXONOMY_TOKENS:
        if _token_in_text(token, normalized) and canonical not in matches:
            matches.append(canonical)
    return matches


def _canonical_or_normalized_fixed(value: str) -> str:
    normalized = _token(value)
    return _exact_documented_label(normalized) or normalized


def configured_threat_labels(values: Iterable[str]) -> tuple[str, ...]:
    """Canonical form of operator-configured threat classes.

    Exact documented classes and aliases use the fixed canonical taxonomy;
    custom classes keep their normalized wording, even when they contain a
    documented alias as a token. Ordering is stable and duplicates are removed.
    """
    labels: list[str] = []
    for item in values:
        canonical = _canonical_or_normalized_fixed(item)
        if canonical and canonical not in labels:
            labels.append(canonical)
    return tuple(labels)


def allowed_prompt_labels(extra_threat_labels: Iterable[str] = ()) -> list[str]:
    """The exact ``label`` values the live prompt permits."""
    labels: list[str] = []
    for item in (
        *THREAT_LABELS,
        *configured_threat_labels(extra_threat_labels),
        BENIGN_LABEL,
        UNKNOWN_LABEL,
    ):
        if item not in labels:
            labels.append(item)
    return labels


def canonicalize_label(value: str, extra_threat_labels: Iterable[str] = ()) -> LabelMapping:
    """Map free text onto a canonical taxonomy label.

    Exact canonical values pass through unchanged; documented aliases and
    keyword paraphrases map onto their canonical threat label; benign wording
    maps to ``benign``. When ``extra_threat_labels`` supplies the operator's
    configured scope classes, matching custom classes map onto their canonical
    configured form as part of that effective taxonomy. Exact configured labels
    win over paraphrase inference. Negated, benign-qualified, or multi-class
    free text across the combined effective taxonomy is too ambiguous to
    canonicalize safely and falls back to ``unknown`` so callers can flag it.
    ``recognized`` records whether the raw wording was itself part of the
    allowed vocabulary.
    """
    normalized = _token(value)
    configured = configured_threat_labels(extra_threat_labels)
    recognized = normalized in _RECOGNIZED_VOCABULARY or normalized in configured
    if not normalized:
        return LabelMapping(UNKNOWN_LABEL, value, in_taxonomy=False, recognized=False)
    if normalized in _BENIGN_TOKENS:
        return LabelMapping(BENIGN_LABEL, value, in_taxonomy=False, recognized=recognized)
    if normalized == UNKNOWN_LABEL:
        return LabelMapping(UNKNOWN_LABEL, value, in_taxonomy=False, recognized=recognized)
    if normalized in configured:
        return LabelMapping(normalized, value, in_taxonomy=True, recognized=True)
    exact = _exact_documented_label(normalized)
    if exact is not None:
        return LabelMapping(exact, value, in_taxonomy=True, recognized=recognized)
    if _NEGATION_OR_BENIGN_TOKENS.intersection(normalized.split("_")):
        return LabelMapping(UNKNOWN_LABEL, value, in_taxonomy=False, recognized=recognized)

    matches = _documented_paraphrase_matches(normalized)
    for configured_label in configured:
        if _token_in_text(configured_label, normalized) and configured_label not in matches:
            matches.append(configured_label)
    if len(matches) == 1:
        return LabelMapping(matches[0], value, in_taxonomy=True, recognized=recognized)
    return LabelMapping(UNKNOWN_LABEL, value, in_taxonomy=False, recognized=recognized)


def canonical_or_normalized(value: str) -> str:
    """Canonical label when ``value`` is in the taxonomy, else its token form.

    Used for configured scope threat classes: documented classes are compared
    in canonical form, custom classes keep their normalized wording.
    """
    return _canonical_or_normalized_fixed(value)
