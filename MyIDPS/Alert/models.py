"""Alert data contracts independent from packet matching."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping

from .severity import Severity, normalize_severity


def _json_safe(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(item) for item in value]
    if isinstance(value, Severity):
        return value.value
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        return f"hex:{value.hex()}"
    return str(value)


@dataclass(frozen=True)
class Alert:
    """One operator-visible alert group after aggregation."""

    alert_id: str
    sid: int
    msg: str
    severity: Severity | str
    src_ip: str
    dst_ip: str
    protocol: str
    first_seen: str
    last_seen: str
    count: int
    rev: int | None = None
    classtype: str | None = None
    priority: int | None = None
    src_port: int | None = None
    dst_port: int | None = None
    application_protocol: str = "UNKNOWN"
    flow_id: str | None = None
    aggregation_key: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not str(self.alert_id).strip():
            raise ValueError("alert_id must not be empty")
        if int(self.sid) <= 0:
            raise ValueError("sid must be positive")
        if not str(self.msg).strip():
            raise ValueError("msg must not be empty")
        if not str(self.src_ip).strip() or not str(self.dst_ip).strip():
            raise ValueError("src_ip and dst_ip must not be empty")
        if not str(self.protocol).strip():
            raise ValueError("protocol must not be empty")
        if not str(self.first_seen).strip() or not str(self.last_seen).strip():
            raise ValueError("first_seen and last_seen must not be empty")
        if int(self.count) < 1:
            raise ValueError("count must be positive")
        object.__setattr__(self, "severity", normalize_severity(self.severity))
        object.__setattr__(self, "protocol", str(self.protocol).upper())
        object.__setattr__(
            self,
            "application_protocol",
            str(self.application_protocol or "UNKNOWN").upper(),
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe alert representation."""
        result = {
            "alert_id": self.alert_id,
            "sid": self.sid,
            "rev": self.rev,
            "msg": self.msg,
            "classtype": self.classtype,
            "priority": self.priority,
            "severity": self.severity.value,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "application_protocol": self.application_protocol,
            "flow_id": self.flow_id,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "count": self.count,
            "aggregation_key": self.aggregation_key,
            "metadata": self.metadata,
        }
        return _json_safe(result)


@dataclass(frozen=True)
class AlertOccurrence:
    """One accepted normalized event belonging to an alert group."""

    alert_id: str
    event_timestamp: str
    sid: int
    severity: Severity | str
    src_ip: str
    dst_ip: str
    protocol: str
    occurrence_id: int | None = None
    classtype: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    application_protocol: str = "UNKNOWN"
    flow_id: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not str(self.alert_id).strip():
            raise ValueError("alert_id must not be empty")
        if int(self.sid) <= 0:
            raise ValueError("sid must be positive")
        if not str(self.event_timestamp).strip():
            raise ValueError("event_timestamp must not be empty")
        object.__setattr__(self, "severity", normalize_severity(self.severity))
        object.__setattr__(self, "protocol", str(self.protocol).upper())
        object.__setattr__(
            self,
            "application_protocol",
            str(self.application_protocol or "UNKNOWN").upper(),
        )

    def to_dict(self) -> dict[str, Any]:
        return _json_safe(
            {
                "occurrence_id": self.occurrence_id,
                "alert_id": self.alert_id,
                "event_timestamp": self.event_timestamp,
                "sid": self.sid,
                "classtype": self.classtype,
                "severity": self.severity.value,
                "src_ip": self.src_ip,
                "src_port": self.src_port,
                "dst_ip": self.dst_ip,
                "dst_port": self.dst_port,
                "protocol": self.protocol,
                "application_protocol": self.application_protocol,
                "flow_id": self.flow_id,
                "metadata": self.metadata,
            }
        )


class IngestStatus(str, Enum):
    """Result category returned by a future Alert Manager."""

    ACCEPTED = "accepted"
    FILTERED = "filtered"
    REJECTED = "rejected"


@dataclass(frozen=True)
class IngestResult:
    """Stable result contract for normalize/filter/aggregate processing."""

    status: IngestStatus
    alert: Alert | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "alert": self.alert.to_dict() if self.alert else None,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class AlertQuery:
    """Query filters shared by Alert Repository and Report Module."""

    from_time: str | None = None
    to_time: str | None = None
    severity: Severity | str | None = None
    sid: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    protocol: str | None = None
    application_protocol: str | None = None
    limit: int | None = None

    def __post_init__(self) -> None:
        if self.severity is not None:
            object.__setattr__(self, "severity", normalize_severity(self.severity))
        if self.sid is not None and int(self.sid) <= 0:
            raise ValueError("sid must be positive")
        if self.limit is not None and int(self.limit) <= 0:
            raise ValueError("limit must be positive")
        if self.protocol is not None:
            object.__setattr__(self, "protocol", str(self.protocol).upper())
        if self.application_protocol is not None:
            object.__setattr__(
                self,
                "application_protocol",
                str(self.application_protocol).upper(),
            )
