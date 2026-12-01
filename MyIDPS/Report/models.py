"""Base request/result models for Report Module."""

from dataclasses import dataclass, field
from typing import Any

try:
    from ..Alert.models import AlertQuery, _json_safe
except ImportError:  # Support ``cd MyIDPS && python3`` imports.
    from Alert.models import AlertQuery, _json_safe


@dataclass(frozen=True)
class ReportPeriod:
    """UTC period contract used by the report CLI and generator."""

    from_time: str
    to_time: str

    def __post_init__(self) -> None:
        if not str(self.from_time).strip() or not str(self.to_time).strip():
            raise ValueError("report period requires from_time and to_time")

    def to_dict(self) -> dict[str, str]:
        return {"from": self.from_time, "to": self.to_time}


@dataclass(frozen=True)
class ReportRequest:
    """Filters and presentation options accepted by ReportGenerator."""

    period: ReportPeriod
    filters: AlertQuery = field(default_factory=AlertQuery)
    top_n: int = 10
    time_bucket: str = "hour"

    def __post_init__(self) -> None:
        if self.top_n <= 0:
            raise ValueError("top_n must be positive")
        bucket = str(self.time_bucket).lower()
        if bucket not in {"hour", "minute"}:
            raise ValueError("time_bucket must be 'hour' or 'minute'")
        object.__setattr__(self, "time_bucket", bucket)


@dataclass(frozen=True)
class ReportResult:
    """JSON-safe result shape reserved for Report Generator output."""

    period: ReportPeriod
    summary: dict[str, int] = field(
        default_factory=lambda: {"total_alerts": 0, "total_count": 0}
    )
    severity_distribution: dict[str, int] = field(
        default_factory=lambda: {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
        }
    )
    top_sids: tuple[dict[str, Any], ...] = ()
    top_classtypes: tuple[dict[str, Any], ...] = ()
    top_source_ips: tuple[dict[str, Any], ...] = ()
    top_destination_ips: tuple[dict[str, Any], ...] = ()
    transport_protocols: tuple[dict[str, Any], ...] = ()
    application_protocols: tuple[dict[str, Any], ...] = ()
    time_series: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return the stable machine-readable report shape."""
        return _json_safe(
            {
                "period": self.period.to_dict(),
                "summary": self.summary,
                "severity_distribution": self.severity_distribution,
                "top_sids": self.top_sids,
                "top_classtypes": self.top_classtypes,
                "top_source_ips": self.top_source_ips,
                "top_destination_ips": self.top_destination_ips,
                "transport_protocols": self.transport_protocols,
                "application_protocols": self.application_protocols,
                "time_series": self.time_series,
            }
        )
