"""Normalize Detection Events at the Alert Module boundary.

The normalizer accepts the JSON-safe shape produced by
``DetectionEvent.to_dict()`` and also accepts an object exposing
``to_dict()``.  It deliberately does not import or invoke the rule matcher.
"""

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
import ipaddress
from typing import Any, Mapping

from .models import _json_safe


class NormalizationError(ValueError):
    """A field cannot be converted to the Alert Module contract."""

    def __init__(self, field_name: str, message: str):
        self.field_name = field_name
        self.message = message
        super().__init__(f"{field_name}: {message}")


@dataclass(frozen=True)
class NormalizedDetectionEvent:
    """Validated, transport-level data ready for filtering and aggregation."""

    timestamp: str
    sid: int
    msg: str
    src_ip: str
    dst_ip: str
    protocol: str
    priority: int | None = None
    rev: int | None = None
    classtype: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    application_protocol: str = "UNKNOWN"
    flow_id: str | None = None
    flow_direction: str | None = None
    packet_number: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe representation without raw packet payload."""
        return _json_safe(
            {
                "timestamp": self.timestamp,
                "packet_number": self.packet_number,
                "flow_id": self.flow_id,
                "sid": self.sid,
                "rev": self.rev,
                "msg": self.msg,
                "classtype": self.classtype,
                "priority": self.priority,
                "src_ip": self.src_ip,
                "src_port": self.src_port,
                "dst_ip": self.dst_ip,
                "dst_port": self.dst_port,
                "protocol": self.protocol,
                "application_protocol": self.application_protocol,
                "flow_direction": self.flow_direction,
                "metadata": self.metadata,
            }
        )


@dataclass(frozen=True)
class NormalizationResult:
    """Structured result returned for every normalization attempt."""

    valid: bool
    event: NormalizedDetectionEvent | None = None
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    @classmethod
    def ok(
        cls,
        event: NormalizedDetectionEvent,
        warnings: tuple[str, ...] = (),
    ) -> "NormalizationResult":
        return cls(valid=True, event=event, warnings=warnings)

    @classmethod
    def invalid(cls, errors: list[str] | tuple[str, ...]) -> "NormalizationResult":
        return cls(valid=False, errors=tuple(errors))

    @property
    def is_valid(self) -> bool:
        """Readable alias for callers that prefer an explicit property."""
        return self.valid

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "event": self.event.to_dict() if self.event else None,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


def normalize_timestamp(value: Any) -> str:
    """Convert a timestamp to ISO-8601 UTC with a trailing ``Z``.

    Naive datetime/string values are interpreted as UTC.  This is explicit so
    that alert ordering and later time-window queries use one timezone.
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime.combine(value, datetime.min.time())
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            parsed = datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError("timestamp number is outside the supported range") from exc
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("timestamp must not be empty")
        if text.endswith(("Z", "z")):
            text = f"{text[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError("expected ISO-8601 timestamp") from exc
    else:
        raise ValueError("unsupported timestamp type")

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    parsed = parsed.astimezone(timezone.utc)
    return parsed.isoformat(timespec="microseconds").replace("+00:00", "Z")


def normalize_sid(value: Any) -> int:
    """Convert a SID to a positive integer."""
    if isinstance(value, bool):
        raise ValueError("SID must be an integer")
    try:
        sid = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("SID must be an integer") from exc
    if sid <= 0:
        raise ValueError("SID must be positive")
    return sid


def normalize_priority(value: Any) -> int | None:
    """Convert optional rule priority; invalid optional values become None."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return None
    try:
        priority = int(value)
    except (TypeError, ValueError):
        return None
    return priority if priority > 0 else None


def normalize_revision(value: Any) -> int | None:
    """Convert optional rule revision; invalid optional values become None."""
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        revision = int(value)
    except (TypeError, ValueError):
        return None
    return revision if revision > 0 else None


def normalize_protocol(value: Any) -> str:
    """Normalize a required transport protocol to uppercase text."""
    if value is None:
        raise ValueError("protocol is required")
    text = str(value).strip().upper()
    if not text:
        raise ValueError("protocol must not be empty")
    return text


def normalize_ip(value: Any) -> str:
    """Validate and canonicalize an IPv4 or IPv6 address."""
    if value is None:
        raise ValueError("IP address is required")
    text = str(value).strip()
    if not text:
        raise ValueError("IP address must not be empty")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValueError("invalid IPv4/IPv6 address") from exc


def normalize_port(value: Any) -> int | None:
    """Normalize an optional port.

    Missing, malformed or out-of-range optional ports become ``None``.  The
    source/destination IP and other required fields are validated separately.
    """
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def normalize_application_protocol(value: Any) -> str:
    """Normalize an optional application protocol, defaulting to UNKNOWN."""
    if value is None:
        return "UNKNOWN"
    text = str(value).strip().upper()
    return text or "UNKNOWN"


def _as_mapping(event: Any) -> Mapping[str, Any]:
    if isinstance(event, Mapping):
        return event
    to_dict = getattr(event, "to_dict", None)
    if callable(to_dict):
        converted = to_dict()
        if isinstance(converted, Mapping):
            return converted
    raise ValueError("event must be a mapping or expose to_dict()")


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _first(mapping: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _required_text(value: Any, field_name: str) -> str:
    text = _optional_text(value)
    if text is None:
        raise NormalizationError(field_name, "value is required")
    return text


def normalize_detection_event(
    event: Any,
    application_protocol: Any = None,
) -> NormalizationResult:
    """Normalize one Detection Event without raising to the caller.

    The optional ``application_protocol`` argument is supplied by the capture
    boundary because the current DetectionEvent packet summary intentionally
    contains transport data only.  A value present in the event is used when
    the explicit argument is absent.
    """
    try:
        raw_event = _as_mapping(event)
        packet = _mapping(raw_event.get("packet"))
        rule = _mapping(raw_event.get("rule"))

        # Also accept a flattened event from a file or external producer.
        packet_data = packet or raw_event
        rule_data = rule or raw_event

        timestamp_value = raw_event.get("timestamp")
        try:
            timestamp = normalize_timestamp(timestamp_value)
        except ValueError as exc:
            raise NormalizationError("timestamp", str(exc)) from exc

        try:
            sid = normalize_sid(_first(rule_data, "sid"))
        except ValueError as exc:
            raise NormalizationError("sid", str(exc)) from exc
        msg = _required_text(_first(rule_data, "msg", "message"), "msg")
        try:
            protocol = normalize_protocol(_first(packet_data, "protocol"))
        except ValueError as exc:
            raise NormalizationError("protocol", str(exc)) from exc
        try:
            src_ip = normalize_ip(_first(packet_data, "src_ip", "source_ip"))
        except ValueError as exc:
            raise NormalizationError("src_ip", str(exc)) from exc
        try:
            dst_ip = normalize_ip(
                _first(packet_data, "dst_ip", "dest_ip", "destination_ip")
            )
        except ValueError as exc:
            raise NormalizationError("dst_ip", str(exc)) from exc

        explicit_application = application_protocol
        event_application = _first(
            raw_event,
            "application_protocol",
        )
        packet_application = _first(packet_data, "application_protocol")
        nested_application = _mapping(raw_event.get("application"))
        application_value = (
            explicit_application
            if explicit_application is not None
            else event_application
            if event_application is not None
            else packet_application
            if packet_application is not None
            else nested_application.get("protocol")
        )

        metadata = {
            "event_type": _optional_text(raw_event.get("event_type")),
            "match": _json_safe(_mapping(raw_event.get("match"))),
        }
        flow_direction = _optional_text(
            _first(packet_data, "flow_direction", "direction")
        )
        if flow_direction is not None:
            flow_direction = flow_direction.lower()

        normalized = NormalizedDetectionEvent(
            timestamp=timestamp,
            packet_number=_optional_text(
                _first(raw_event, "packet_number")
                if "packet_number" in raw_event
                else packet_data.get("number")
            ),
            flow_id=_optional_text(
                _first(raw_event, "flow_id")
                if "flow_id" in raw_event
                else packet_data.get("flow_id")
            ),
            sid=sid,
            rev=normalize_revision(_first(rule_data, "rev")),
            msg=msg,
            classtype=_optional_text(_first(rule_data, "classtype")),
            priority=normalize_priority(_first(rule_data, "priority")),
            src_ip=src_ip,
            src_port=normalize_port(_first(packet_data, "src_port", "source_port")),
            dst_ip=dst_ip,
            dst_port=normalize_port(
                _first(packet_data, "dst_port", "dest_port", "destination_port")
            ),
            protocol=protocol,
            application_protocol=normalize_application_protocol(application_value),
            flow_direction=flow_direction,
            metadata=metadata,
        )
        return NormalizationResult.ok(normalized)
    except NormalizationError as exc:
        return NormalizationResult.invalid((str(exc),))
    except (TypeError, ValueError) as exc:
        return NormalizationResult.invalid((str(exc),))
    except Exception as exc:  # Defensive boundary: malformed event must not crash capture.
        return NormalizationResult.invalid((f"event: unexpected normalization error: {exc}",))


# Short alias for callers that already use the noun "event" in their API.
normalize_event = normalize_detection_event


__all__ = [
    "NormalizationError",
    "NormalizationResult",
    "NormalizedDetectionEvent",
    "normalize_application_protocol",
    "normalize_detection_event",
    "normalize_event",
    "normalize_ip",
    "normalize_port",
    "normalize_priority",
    "normalize_protocol",
    "normalize_revision",
    "normalize_sid",
    "normalize_timestamp",
]
