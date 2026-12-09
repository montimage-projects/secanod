from __future__ import annotations

import ipaddress
import math
import re
import secrets
from datetime import UTC, datetime
from typing import Any

from .models import Alert, EvidenceBundle

# Generic URI-scheme matcher: ws/wss, http(s), ftp and other ``scheme://``
# forms all carry host, path and query segments that may embed session or
# asset identifiers, so the complete URL is pseudonymised as one token.
_URL_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{1,31}://[^\s)\]}>'\"]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_HOSTNAME_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\b")
# Canonical MAC addresses appear both colon-separated (Linux/Wireshark style)
# and hyphen-separated (Windows/IEEE style); mixed-separator forms are not a
# canonical representation and are left to the other identifier patterns.
_MAC_RE = re.compile(r"\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b|\b[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}\b")
_IPV4_RE = re.compile(
    r"(?<!\d)(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?!\d)"
)
_IPV6_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f:]{2,39}(?![0-9A-Fa-f:])")
_STIX_ID_RE = re.compile(
    r"\b[a-z0-9-]+--[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_KEY_PART_RE = re.compile(r"[^a-z0-9]+")
# Timestamp candidates embedded in attacker-controlled keys or composite text are
# typically separated from surrounding words by dots, underscores or hyphens, but
# adversarial keys may also glue them directly to letters. The leading boundary
# therefore only excludes digits (so a longer digit run is never fragmented), and
# there is deliberately no trailing boundary: the greedy optional groups consume the
# complete timestamp, so nothing parseable is left behind instead of a partial match.
# Every match is still validated with ``datetime.fromisoformat`` before redaction.
_ISO_DATETIME_RE = re.compile(
    r"(?<!\d)(?:\d{4}-\d{2}-\d{2}|\d{8}|\d{4}-?W\d{2}-?\d)[Tt ]"
    r"\d{2}:?\d{2}(?::?\d{2}(?:[.,]\d+)?)?"
    r"(?:[Zz]|[+-]\d{2}(?::?\d{2}(?::?\d{2}(?:[.,]\d+)?)?)?)?"
)
# Epoch candidates are matched as maximal digit runs (digit adjacency is excluded on
# both sides so a longer digit string can never be partially redacted) and validated
# against the plausible epoch window below, which keeps ordinary small integers and
# non-timestamp identifiers readable.
_EPOCH_CANDIDATE_RE = re.compile(r"(?<!\d)\d{9,19}(?:\.\d+)?(?!\d)")

# Epochs outside this range are far more likely to be identifiers or metrics in
# current secAnoD telemetry than Unix timestamps. The scaled ranges cover values
# expressed in seconds, milliseconds, microseconds, or nanoseconds.
_MIN_PLAUSIBLE_EPOCH_SECONDS = 946684800.0  # 2000-01-01T00:00:00Z
_MAX_PLAUSIBLE_EPOCH_SECONDS = 4102444800.0  # 2100-01-01T00:00:00Z

_KEY_KINDS = {
    "address": "address",
    "asset": "asset",
    "charge": "asset",
    "chargepoint": "asset",
    "connector": "asset",
    "device": "asset",
    "email": "email",
    "host": "host",
    "hostname": "host",
    "identity": "identity",
    "ip": "ip",
    "ipv4": "ip",
    "ipv6": "ip",
    "location": "location",
    "mac": "mac",
    "path": "path",
    "probe": "probe",
    "sensor": "probe",
    "serial": "asset",
    "source": "probe",
    "station": "asset",
    "uc": "uc",
    "uri": "uri",
    "url": "url",
    "user": "user",
    "username": "user",
    # Fused lowercase forms of the OCPP authorisation/session fields below, for
    # keys that carry no camel, snake or dotted separator to split on.
    "idtag": "user",
    "transactionid": "session",
}

# OCPP authorisation and session identifier fields: ``idTag``/``id_tag``/
# ``OCPP_EXAMPLE.id_tag`` and ``transactionId``/``transaction_id`` split into
# these part combinations. Neither ``id`` nor ``tag`` alone is sensitive, so
# the combinations are matched explicitly instead of adding the single parts
# to ``_KEY_KINDS`` (which would classify every generic ``id`` or ``tag`` key).
_KEY_KIND_COMBINATIONS = (
    (frozenset({"id", "tag"}), "user"),
    (frozenset({"transaction", "id"}), "session"),
)

# Object-valued fields with these names often describe a network asset, person,
# or session. Generic ``id``/``ids``/``name``/``names``/``value``/``values``
# children below them are therefore identifying even though those child keys are
# benign elsewhere in the payload.
_CONTEXT_KEY_KINDS = {
    "asset": "asset",
    "assets": "asset",
    "charge": "asset",
    "chargepoint": "asset",
    "chargepoints": "asset",
    "connector": "asset",
    "connectors": "asset",
    "device": "asset",
    "devices": "asset",
    "equipment": "asset",
    "host": "asset",
    "hosts": "asset",
    "probe": "asset",
    "probes": "asset",
    "sensor": "asset",
    "sensors": "asset",
    "station": "asset",
    "stations": "asset",
    "session": "session",
    "sessions": "session",
    "transaction": "session",
    "transactions": "session",
    "location": "location",
    "locations": "location",
    "identity": "identity",
    "identities": "identity",
    "entity": "identity",
    "entities": "identity",
    "actor": "identity",
    "actors": "identity",
    "principal": "identity",
    "principals": "identity",
    "subject": "identity",
    "subjects": "identity",
    "user": "user",
    "users": "user",
    "account": "user",
    "accounts": "user",
}
# Generic singular and plural identifier-vocabulary children of a contextual
# object. The plural forms cover the common array shapes (``{"asset": {"ids":
# [...]}}``); ``values`` is included for consistency with the already-recognised
# singular ``value``, and only ever applies below an active sensitive context,
# so structural uses elsewhere (``{"metrics": {"values": [...]}}``) stay readable.
_CONTEXT_VALUE_KEY_PARTS = frozenset(
    {"id", "ids", "identifier", "identifiers", "name", "names", "value", "values"}
)

# Sensitive parents whose key parts indicate a map keyed by identifiers rather than
# one object with fixed fields: plurals such as ``assets``/``sessions`` and the
# ``per`` prefix of composite names such as ``perAssetSessions``. Dynamic keys below
# them are contextual identifiers, while singular parents (``asset``, ``session``)
# are object-like and keep their field names readable.
_MAP_LIKE_KEY_PARTS = frozenset(
    {
        "per",
        "assets",
        "devices",
        "sessions",
        "transactions",
        "locations",
        "identities",
        "users",
        "accounts",
        "chargepoints",
        "connectors",
        "hosts",
        "probes",
        "sensors",
        "stations",
        "entities",
        "actors",
        "principals",
        "subjects",
    }
)

# Field-name vocabulary that is structural rather than identifying wherever it
# appears, so a dynamic-looking map key built from these words alone stays readable.
_STRUCTURAL_KEY_PARTS = frozenset(
    set(_KEY_KINDS)
    | set(_CONTEXT_KEY_KINDS)
    | set(_CONTEXT_VALUE_KEY_PARTS)
    | {
        "at",
        "count",
        "counts",
        "details",
        "end",
        "first",
        "from",
        "items",
        "key",
        "kind",
        "label",
        "last",
        "meta",
        "metrics",
        "start",
        "state",
        "status",
        "summary",
        "to",
        "total",
        "type",
        "values",
    }
)

# Structural vocabulary that names an aspect of a thing (its count, status,
# timing or type) rather than the thing itself. A scalar beneath a composite
# key such as ``transactionCount`` or ``session_count`` describes that aspect,
# so it must not be read as a contextual identifier; a scalar beneath a key
# built from the contextual word alone (``sessions``, ``active_sessions``,
# ``ocpp.session``) is the identifier of the contextual thing.
_CONTEXT_ASPECT_KEY_PARTS = frozenset(
    part
    for part in _STRUCTURAL_KEY_PARTS
    if part not in _KEY_KINDS and part not in _CONTEXT_KEY_KINDS and part not in _CONTEXT_VALUE_KEY_PARTS
)


def _key_parts(key: str) -> set[str]:
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key)
    return {part for part in _KEY_PART_RE.split(separated.lower()) if part}


def _kind_for_key(key: str) -> str | None:
    parts = _key_parts(key)
    for combination, kind in _KEY_KIND_COMBINATIONS:
        if combination <= parts:
            return kind
    for part, kind in _KEY_KINDS.items():
        if part in parts:
            return kind
    return None


_TIME_KEY_PARTS = frozenset({"timestamp", "utime", "datetime"})
_TIME_KEY_COMBINATIONS = (
    frozenset({"first", "seen"}),
    frozenset({"last", "seen"}),
    frozenset({"first", "observed"}),
    frozenset({"last", "observed"}),
    frozenset({"window", "start"}),
    frozenset({"window", "end"}),
    frozenset({"start", "time"}),
    frozenset({"end", "time"}),
    frozenset({"start", "date"}),
    frozenset({"end", "date"}),
    frozenset({"date", "time"}),
    frozenset({"created", "at"}),
    frozenset({"modified", "at"}),
    frozenset({"updated", "at"}),
    frozenset({"observed", "at"}),
)
_TIME_PARENT_PARTS = frozenset({"window", "time", "interval", "period", "timing"})
_TIME_BOUNDARY_PARTS = frozenset({"start", "end", "from", "to"})


def _context_kind_for_key(key: str) -> str | None:
    parts = _key_parts(key)
    for part, kind in _CONTEXT_KEY_KINDS.items():
        if part in parts:
            return kind
    return None


def _contextual_kind_for_value(key: str, context_kind: str | None) -> str | None:
    if context_kind is None:
        return None
    if _key_parts(key) & _CONTEXT_VALUE_KEY_PARTS:
        return context_kind
    return None


def _contextual_scalar_key_kind(key: str) -> str | None:
    """Whether a scalar directly beneath this key is itself a contextual identifier.

    The key must carry a contextual word (``sessions``, ``asset``, ``entity``…)
    and no aspect vocabulary: ``{"sessions": ["sess-1"]}`` lists session
    identifiers, while ``transactionCount`` or ``session_count`` describe an
    aspect of the sessions rather than naming one.
    """
    kind = _context_kind_for_key(key)
    if kind is None:
        return None
    if _key_parts(key) & _CONTEXT_ASPECT_KEY_PARTS:
        return None
    return kind


def _is_map_like_key(key: str) -> bool:
    return bool(_key_parts(key) & _MAP_LIKE_KEY_PARTS)


def _is_contextual_map_key(key: str) -> bool:
    """Whether a key directly below a map-like sensitive parent is a dynamic identifier.

    Keys built purely from known structural field vocabulary (``count``, ``start``,
    ``id``…) describe the map rather than one of its entries. Numeric keys are not
    exempt: session and transaction maps are commonly keyed by numeric identifiers
    such as OCPP transaction ids. Plausible epoch-shaped numeric keys never reach
    this classification because the timestamp pass rewrites them first.
    """
    if not key:
        return False
    return not _key_parts(key) <= _STRUCTURAL_KEY_PARTS


def _is_time_key(key: str) -> bool:
    parts = _key_parts(key)
    if parts & _TIME_KEY_PARTS:
        return True
    return any(combination <= parts for combination in _TIME_KEY_COMBINATIONS)


def _is_time_parent_key(key: str) -> bool:
    return bool(_key_parts(key) & _TIME_PARENT_PARTS)


def _is_time_boundary_key(key: str) -> bool:
    return bool(_key_parts(key) & _TIME_BOUNDARY_PARTS)


# Lowercase dot-separated protocol/structural labels that never identify a network
# asset. A hostname-shaped match inside a dictionary key is only left readable when
# every one of its labels is in this set; anything else is pseudonymised because
# attacker-controlled keys can embed real hostnames that are syntactically
# indistinguishable from dotted protocol field names.
_BENIGN_KEY_LABELS = frozenset(
    {
        "ar",
        "arp",
        "dest",
        "dst",
        "ethernet",
        "flags",
        "host",
        "http",
        "icmp",
        "ip",
        "ipv4",
        "ipv6",
        "meta",
        "path",
        "port",
        "src",
        "tcp",
        "type",
        "udp",
        "utime",
        "websocket",
    }
)


def _is_sensitive_key_hostname(candidate: str) -> bool:
    labels = candidate.split(".")
    return any(label.lower() not in _BENIGN_KEY_LABELS for label in labels)


def _finite_float(text: str) -> float | None:
    try:
        value = float(text)
    except (OverflowError, ValueError):
        return None
    return value if math.isfinite(value) else None


def _epoch_seconds(value: float) -> float | None:
    if not math.isfinite(value) or value <= 0:
        return None
    for scale in (1.0, 1_000.0, 1_000_000.0, 1_000_000_000.0):
        seconds = value / scale
        if _MIN_PLAUSIBLE_EPOCH_SECONDS <= seconds <= _MAX_PLAUSIBLE_EPOCH_SECONDS:
            return seconds
    return None


def _parse_iso_timestamp_text(text: str) -> float | None:
    iso_text = f"{text[:-1]}+00:00" if text.upper().endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(iso_text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _parse_timestamp_text(value: str) -> float | None:
    text = value.strip()
    if not text:
        return None
    number = _finite_float(text)
    if number is not None:
        return _epoch_seconds(number) or number
    return _parse_iso_timestamp_text(text)


def _timestamp_from_scalar(value: Any) -> float | None:
    """Return an epoch timestamp for unambiguous scalar timestamp representations."""
    if isinstance(value, int | float) and not isinstance(value, bool):
        return _epoch_seconds(float(value))
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    number = _finite_float(text)
    if number is not None:
        return _epoch_seconds(number)
    return _parse_iso_timestamp_text(text)


def _replacement_is_bounded(text: str, start: int, end: int, original: str) -> bool:
    """Whether a free-text match is bounded by separators rather than glued into a word.

    Underscores, hyphens, dots and whitespace are composite separators, not word
    characters: an identifier must not stay readable inside composites such as
    ``cp-99_sessions`` just because the joiner is an underscore. Only
    alphanumeric neighbours block the replacement, which keeps ordinary words
    (``therefore``) and longer numbers (``1700007``) intact when they merely
    contain a short registered value. Digit-only values keep the extra
    ``.``/``:`` guard so fragments of longer numbers, versions or addresses are
    never rewritten.
    """
    if original[0].isalnum() and start > 0 and text[start - 1].isalnum():
        return False
    if original[-1].isalnum() and end < len(text) and text[end].isalnum():
        return False
    if original.isdigit() and (
        (start > 0 and text[start - 1] in ".:") or (end < len(text) and text[end] in ".:")
    ):
        return False
    return True


def _replacement_is_bounded_in_key(text: str, start: int, end: int, original: str) -> bool:
    """Whether a registered-value match may be replaced inside a dictionary key.

    Dictionary keys are attacker-controlled composites rather than prose, so a
    registered identifier embedded in one is replaced regardless of its length
    and even when glued to letters: there is no ordinary word to corrupt inside
    a key, only structure, and leaving the match readable would let attackers
    smuggle identifiers past the pseudonymisation. The exception is digit-only
    values, which still require digit boundaries because a longer digit run is
    a different number rather than a composite embedding of the registered one.
    """
    if not original.isdigit():
        return True
    if start > 0 and (text[start - 1].isdigit() or text[start - 1] in ".:"):
        return False
    if end < len(text) and (text[end].isdigit() or text[end] in ".:"):
        return False
    return True


def _is_distinctive_value(value: str) -> bool:
    """Whether a registered value is distinctive enough to replace wherever it appears.

    Long mixed-shape identifiers (letters combined with digits or separators, such
    as ``charger-01`` or ``sess-9``) essentially never appear inside unrelated text
    by coincidence, so refusing to replace them next to word characters only lets
    attackers hide them in composites like ``xcharger-01``. Short or purely
    numeric/alphabetic values instead rely on the separator-aware boundary policy
    in free text because they do appear inside ordinary words, numbers and longer
    identifiers.
    """
    return len(value) >= 6 and not value.isdigit() and not value.isalpha()


def _valid_ipv6(candidate: str) -> bool:
    if ":" not in candidate:
        return False
    try:
        return isinstance(ipaddress.ip_address(candidate), ipaddress.IPv6Address)
    except ValueError:
        return False


class ExternalPayloadAnonymizer:
    """Per-request pseudonymisation for the exact payload sent to an external LLM."""

    def __init__(self, time_base: float | None = None):
        self._salt = secrets.token_hex(4)
        self._tokens_by_value: dict[str, str] = {}
        self._values_by_token: dict[str, str] = {}
        self.time_base = time_base

    @classmethod
    def for_alert_evidence(cls, alert: Alert, evidence: EvidenceBundle) -> ExternalPayloadAnonymizer:
        timestamps = [item.timestamp for item in evidence.items if item.timestamp is not None]
        anonymizer = cls(time_base=min(timestamps) if timestamps else None)
        anonymizer.register("alert", alert.alert_id)
        anonymizer.register("uc", alert.uc)
        anonymizer.register("ip", alert.source_ip)
        anonymizer.register("ip", alert.destination_ip)
        anonymizer.register("asset", alert.asset_id)
        for related_id in evidence.related_alert_ids:
            anonymizer.register("alert", related_id)
        for item in evidence.items:
            anonymizer.register("ref", item.ref)
            for key, value in item.attributes.items():
                anonymizer._register_attribute_values(value, key)
        return anonymizer

    def _register_attribute_values(
        self, value: Any, key: str | None = None, context_kind: str | None = None
    ) -> None:
        own_context = _context_kind_for_key(key) if key else None
        active_context = own_context or context_kind
        if isinstance(value, dict):
            register_keys = bool(key and active_context and _is_map_like_key(key))
            for item_key, item_value in value.items():
                key_text = str(item_key)
                if register_keys and _is_contextual_map_key(key_text):
                    self.register(active_context, key_text)
                self._register_attribute_values(item_value, key_text, active_context)
            return
        if isinstance(value, list | tuple):
            for item in value:
                self._register_attribute_values(item, key, active_context)
            return
        kind = _kind_for_key(key) if key else None
        if kind is None and key:
            kind = _contextual_kind_for_value(key, active_context)
        if kind is None and key:
            # A scalar or list item sitting directly beneath a contextual key
            # (``{"assets": "bay-7"}``, ``{"sessions": ["sess-1"]}``) is the
            # identifier of that asset/session/user itself, not metadata.
            kind = _contextual_scalar_key_kind(key)
        if kind and isinstance(value, str | int | float) and not isinstance(value, bool):
            self.register(kind, str(value))

    def register(self, kind: str, value: str | None) -> str | None:
        if not value:
            return value
        if value not in self._tokens_by_value:
            token = f"<{kind}-{self._salt}-{len(self._tokens_by_value) + 1}>"
            self._tokens_by_value[value] = token
            self._values_by_token[token] = value
        return self._tokens_by_value[value]

    def anonymize(self, value: Any, key: str | None = None) -> Any:
        return self._anonymize_value(value, key)

    def _anonymize_value(
        self,
        value: Any,
        key: str | None = None,
        context_kind: str | None = None,
        time_context: bool = False,
    ) -> Any:
        own_context = _context_kind_for_key(key) if key else None
        active_context = own_context or context_kind
        active_time_context = time_context or bool(key and _is_time_parent_key(key))
        if isinstance(value, dict):
            key_context = active_context if key and active_context and _is_map_like_key(key) else None
            anonymized_items = []
            for item_key, item_value in value.items():
                key_text = str(item_key)
                anonymized_value = self._anonymize_value(
                    item_value, key_text, active_context, active_time_context
                )
                anonymized_items.append((self._anonymize_key(key_text, key_context), anonymized_value))
            return dict(anonymized_items)
        if isinstance(value, list | tuple):
            return [self._anonymize_value(item, key, active_context, active_time_context) for item in value]
        if key and (_is_time_key(key) or (active_time_context and _is_time_boundary_key(key))):
            return self._anonymize_timestamp(value)
        if key == "ref" and isinstance(value, str):
            return self.register("ref", value)
        kind = _kind_for_key(key) if key else None
        if kind is None and key:
            kind = _contextual_kind_for_value(key, active_context)
        if kind is None and key:
            # A scalar or list item sitting directly beneath a contextual key
            # (``{"assets": "bay-7"}``, ``{"sessions": ["sess-1"]}``) is the
            # identifier of that asset/session/user itself, not metadata.
            kind = _contextual_scalar_key_kind(key)
        if kind and isinstance(value, str | int | float) and not isinstance(value, bool):
            return self.register(kind, str(value))
        timestamp = _timestamp_from_scalar(value)
        if timestamp is not None:
            return self._anonymize_timestamp_value(timestamp, str(value))
        if isinstance(value, str):
            return self.anonymize_text(value)
        return value

    def _anonymize_timestamp(self, value: Any) -> Any:
        if value is None or value == "":
            return value
        timestamp = None
        if isinstance(value, int | float) and not isinstance(value, bool):
            number = float(value)
            if math.isfinite(number):
                timestamp = _epoch_seconds(number) or number
        elif isinstance(value, str):
            timestamp = _parse_timestamp_text(value)
        if timestamp is not None:
            return self._anonymize_timestamp_value(timestamp, str(value))
        return self.register("timestamp", str(value))

    def _anonymize_timestamp_value(self, timestamp: float, original: str) -> str | float:
        if self.time_base is not None:
            return round(timestamp - self.time_base, 6)
        return str(self.register("timestamp", original))

    def _replace_timestamps_in_text(self, text: str) -> str:
        def replace_iso(match: re.Match[str]) -> str:
            original = match.group(0)
            timestamp = _parse_iso_timestamp_text(original)
            if timestamp is None:
                return original
            return str(self._anonymize_timestamp_value(timestamp, original))

        anonymized = _ISO_DATETIME_RE.sub(replace_iso, text)

        def replace_epoch(match: re.Match[str]) -> str:
            original = match.group(0)
            number = _finite_float(original)
            timestamp = _epoch_seconds(number) if number is not None else None
            if timestamp is None:
                return original
            return str(self._anonymize_timestamp_value(timestamp, original))

        return _EPOCH_CANDIDATE_RE.sub(replace_epoch, anonymized)

    def _anonymize_key(self, key: str, context_kind: str | None = None) -> str:
        """Pseudonymise sensitive content inside a dictionary key.

        Keys are attacker/input-controlled, so the same identifier patterns used for
        values are applied. Hostname-shaped matches stay readable only when every
        dot-separated label is a known non-sensitive protocol/structural word (for
        example ``ip.src`` or ``websocket.path``); any other hostname-shaped content
        is replaced because it may be a real attacker-controlled hostname. When
        ``context_kind`` names a map-like sensitive parent (``sessions``, ``assets``,
        ``perAssetSessions``…), a key that no pattern matched and that is not a known
        structural field name is treated as a dynamic contextual identifier and
        pseudonymised as a whole.
        """
        anonymized = self._replace_pattern(_URL_RE, "url", key)
        anonymized = self._replace_pattern(_EMAIL_RE, "email", anonymized)
        anonymized = self._replace_pattern(
            _HOSTNAME_RE, "host", anonymized, validator=_is_sensitive_key_hostname
        )
        anonymized = self._replace_pattern(_MAC_RE, "mac", anonymized)
        anonymized = self._replace_pattern(_IPV4_RE, "ip", anonymized)
        anonymized = self._replace_pattern(_IPV6_CANDIDATE_RE, "ip", anonymized, validator=_valid_ipv6)
        anonymized = self._replace_pattern(_STIX_ID_RE, "identifier", anonymized)
        anonymized = self._replace_pattern(_UUID_RE, "identifier", anonymized)
        anonymized = self._replace_timestamps_in_text(anonymized)
        anonymized = self._replace_registered(anonymized, in_key=True)
        if anonymized == key and context_kind is not None and _is_contextual_map_key(key):
            return str(self.register(context_kind, key))
        return anonymized

    def anonymize_text(self, text: str) -> str:
        anonymized = text
        anonymized = self._replace_pattern(_URL_RE, "url", anonymized)
        anonymized = self._replace_pattern(_EMAIL_RE, "email", anonymized)
        anonymized = self._replace_pattern(_HOSTNAME_RE, "host", anonymized)
        anonymized = self._replace_pattern(_MAC_RE, "mac", anonymized)
        anonymized = self._replace_pattern(_IPV4_RE, "ip", anonymized)
        anonymized = self._replace_pattern(_IPV6_CANDIDATE_RE, "ip", anonymized, validator=_valid_ipv6)
        anonymized = self._replace_pattern(_STIX_ID_RE, "identifier", anonymized)
        anonymized = self._replace_pattern(_UUID_RE, "identifier", anonymized)
        anonymized = self._replace_timestamps_in_text(anonymized)
        return self._replace_registered(anonymized)

    def _replace_registered(self, text: str, *, in_key: bool = False) -> str:
        if not self._tokens_by_value:
            return text
        alternatives = [re.escape(token) for token in sorted(self._values_by_token, key=len, reverse=True)]
        alternatives.extend(
            re.escape(original) for original in sorted(self._tokens_by_value, key=len, reverse=True)
        )
        pattern = re.compile("|".join(alternatives))

        def replace(match: re.Match[str]) -> str:
            value = match.group(0)
            if value in self._values_by_token:
                return value
            token = self._tokens_by_value.get(value)
            if token is None:
                return value
            if _is_distinctive_value(value):
                return token
            if in_key:
                if _replacement_is_bounded_in_key(text, match.start(), match.end(), value):
                    return token
                return value
            if _replacement_is_bounded(text, match.start(), match.end(), value):
                return token
            return value

        return pattern.sub(replace, text)

    def restore(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {key: self.restore(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.restore(item) for item in value]
        if not isinstance(value, str):
            return value
        restored = value
        for token in sorted(self._values_by_token, key=len, reverse=True):
            restored = restored.replace(token, self._values_by_token[token])
        return restored

    def _replace_pattern(
        self,
        pattern: re.Pattern[str],
        kind: str,
        text: str,
        validator: Any | None = None,
    ) -> str:
        def replace(match: re.Match[str]) -> str:
            value = match.group(0)
            if validator is not None and not validator(value):
                return value
            return str(self.register(kind, value))

        return pattern.sub(replace, text)
