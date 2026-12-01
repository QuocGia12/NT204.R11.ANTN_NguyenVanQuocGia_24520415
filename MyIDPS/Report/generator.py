"""Generate report data from the Alert Repository."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any, Iterable

try:
    from ..Alert.models import AlertOccurrence, AlertQuery
    from ..Alert.repository import AlertRepository
    from ..Alert.severity import SEVERITY_ORDER
except ImportError:  # Support ``cd MyIDPS && python3`` imports.
    from Alert.models import AlertOccurrence, AlertQuery
    from Alert.repository import AlertRepository
    from Alert.severity import SEVERITY_ORDER

from .models import ReportPeriod, ReportRequest, ReportResult


def _parse_utc(value: str) -> datetime:
    text = str(value).strip()
    if text.endswith(("Z", "z")):
        text = f"{text[:-1]}+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _query_for_request(request: ReportRequest) -> AlertQuery:
    """Copy report dimensions into a period-bounded repository query."""
    filters = request.filters
    return AlertQuery(
        from_time=request.period.from_time,
        to_time=request.period.to_time,
        severity=filters.severity,
        sid=filters.sid,
        src_ip=filters.src_ip,
        dst_ip=filters.dst_ip,
        protocol=filters.protocol,
        application_protocol=filters.application_protocol,
    )


def _top_counts(
    values: Iterable[Any],
    field_name: str,
    top_n: int,
) -> tuple[dict[str, Any], ...]:
    counts = Counter(
        "UNKNOWN" if value is None or str(value).strip() == "" else value
        for value in values
    )
    ordered = sorted(
        counts.items(),
        key=lambda item: (-item[1], str(item[0])),
    )[:top_n]
    return tuple({field_name: value, "count": count} for value, count in ordered)


def _top_sid_counts(
    occurrences: Iterable[AlertOccurrence],
    top_n: int,
) -> tuple[dict[str, Any], ...]:
    counts = Counter(int(occurrence.sid) for occurrence in occurrences)
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:top_n]
    return tuple({"sid": sid, "count": count} for sid, count in ordered)


def _time_series(
    occurrences: Iterable[AlertOccurrence],
    bucket: str,
) -> tuple[dict[str, Any], ...]:
    counts: Counter[datetime] = Counter()
    for occurrence in occurrences:
        timestamp = _parse_utc(occurrence.event_timestamp)
        if bucket == "hour":
            timestamp = timestamp.replace(minute=0, second=0, microsecond=0)
        else:
            timestamp = timestamp.replace(second=0, microsecond=0)
        counts[timestamp] += 1

    return tuple(
        {
            "timestamp": (
                timestamp.strftime("%Y-%m-%dT%H:%M:00Z")
                if bucket == "minute"
                else timestamp.strftime("%Y-%m-%dT%H:00:00Z")
            ),
            "count": counts[timestamp],
        }
        for timestamp in sorted(counts)
    )


class ReportGenerator:
    """Compute all BT4 report statistics from stored occurrences."""

    def __init__(self, repository: AlertRepository, default_top_n: int = 10):
        if default_top_n <= 0:
            raise ValueError("default_top_n must be positive")
        self.repository = repository
        self.default_top_n = default_top_n

    def generate(self, request: ReportRequest) -> ReportResult:
        """Return a complete report result for one period and filter set."""
        top_n = request.top_n or self.default_top_n
        query = _query_for_request(request)
        occurrences = self.repository.query_occurrences(query)

        severity_distribution = {
            severity.value: 0 for severity in SEVERITY_ORDER
        }
        for occurrence in occurrences:
            severity_distribution[occurrence.severity.value] = (
                severity_distribution.get(occurrence.severity.value, 0) + 1
            )

        return ReportResult(
            period=request.period,
            summary={
                "total_alerts": self.repository.count_alerts(query),
                "total_count": len(occurrences),
            },
            severity_distribution=severity_distribution,
            top_sids=_top_sid_counts(occurrences, top_n),
            top_classtypes=_top_counts(
                (occurrence.classtype for occurrence in occurrences),
                "classtype",
                top_n,
            ),
            top_source_ips=_top_counts(
                (occurrence.src_ip for occurrence in occurrences),
                "src_ip",
                top_n,
            ),
            top_destination_ips=_top_counts(
                (occurrence.dst_ip for occurrence in occurrences),
                "dst_ip",
                top_n,
            ),
            transport_protocols=_top_counts(
                (occurrence.protocol for occurrence in occurrences),
                "protocol",
                top_n,
            ),
            application_protocols=_top_counts(
                (occurrence.application_protocol for occurrence in occurrences),
                "application_protocol",
                top_n,
            ),
            time_series=_time_series(occurrences, request.time_bucket),
        )

    def generate_period(
        self,
        period: ReportPeriod,
        *,
        top_n: int | None = None,
        time_bucket: str = "hour",
        filters: AlertQuery | None = None,
    ) -> ReportResult:
        """Convenience API for callers that do not need a request object."""
        request = ReportRequest(
            period=period,
            filters=filters or AlertQuery(),
            top_n=top_n or self.default_top_n,
            time_bucket=time_bucket,
        )
        return self.generate(request)


__all__ = ["ReportGenerator"]
