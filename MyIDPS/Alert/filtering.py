"""Severity resolution and configurable filtering for normalized events."""

from dataclasses import dataclass
from typing import Any

from .config import AlertConfig
from .models import IngestStatus
from .normalize import (
    NormalizationResult,
    NormalizedDetectionEvent,
    normalize_detection_event,
)
from .severity import Severity, meets_minimum, resolve_severity


@dataclass(frozen=True)
class FilterDecision:
    """Result of applying severity and suppression rules to one event."""

    status: IngestStatus
    event: NormalizedDetectionEvent | None = None
    severity: Severity | None = None
    reasons: tuple[str, ...] = ()

    @property
    def reason(self) -> str | None:
        """Return a concise reason for rejected or filtered events."""
        return "; ".join(self.reasons) if self.reasons else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "severity": self.severity.value if self.severity else None,
            "event": self.event.to_dict() if self.event else None,
            "reasons": list(self.reasons),
        }


class AlertFilter:
    """Apply BT4 filtering policy without writing or aggregating alerts."""

    def __init__(self, config: AlertConfig):
        self.config = config

    def apply(self, event: NormalizedDetectionEvent) -> FilterDecision:
        """Resolve severity and apply every configured filter to one event."""
        severity = resolve_severity(
            event.priority,
            mapping=self.config.priority_to_severity,
            default=self.config.default_severity,
        )
        reasons: list[str] = []

        if not meets_minimum(severity, self.config.min_severity):
            reasons.append(
                f"severity {severity.value} is below minimum "
                f"{self.config.min_severity.value}"
            )

        if (
            self.config.allowed_severities
            and severity not in self.config.allowed_severities
        ):
            allowed = ", ".join(
                item.value
                for item in sorted(
                    self.config.allowed_severities,
                    key=lambda item: item.value,
                )
            )
            reasons.append(f"severity {severity.value} is not allowed ({allowed})")

        if event.sid in self.config.suppressed_sids:
            reasons.append(f"SID {event.sid} is suppressed")

        if self.config.source_ips and event.src_ip not in self.config.source_ips:
            reasons.append(f"source IP {event.src_ip} is not allowed")

        if (
            self.config.destination_ips
            and event.dst_ip not in self.config.destination_ips
        ):
            reasons.append(f"destination IP {event.dst_ip} is not allowed")

        if self.config.protocols and event.protocol not in self.config.protocols:
            reasons.append(f"protocol {event.protocol} is not allowed")

        if reasons:
            return FilterDecision(
                status=IngestStatus.FILTERED,
                event=event,
                severity=severity,
                reasons=tuple(reasons),
            )

        return FilterDecision(
            status=IngestStatus.ACCEPTED,
            event=event,
            severity=severity,
        )

    def evaluate(self, result: NormalizationResult) -> FilterDecision:
        """Turn a normalization result into a filtering decision."""
        if not result.valid or result.event is None:
            reasons = result.errors or ("event normalization failed",)
            return FilterDecision(
                status=IngestStatus.REJECTED,
                reasons=tuple(reasons),
            )
        return self.apply(result.event)

    def evaluate_event(
        self,
        event: Any,
        application_protocol: Any = None,
    ) -> FilterDecision:
        """Normalize and filter one raw Detection Event in one call."""
        result = normalize_detection_event(
            event,
            application_protocol=application_protocol,
        )
        return self.evaluate(result)


def filter_event(
    event: Any,
    config: AlertConfig,
    application_protocol: Any = None,
) -> FilterDecision:
    """Convenience function for callers that do not need a filter instance."""
    return AlertFilter(config).evaluate_event(
        event,
        application_protocol=application_protocol,
    )


__all__ = ["AlertFilter", "FilterDecision", "filter_event"]
