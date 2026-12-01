"""Render ReportResult as machine-readable JSON and human-readable text."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TextIO

from .models import ReportResult


def _open_destination(destination: str | Path | TextIO, mode: str):
    if hasattr(destination, "write"):
        return destination, False
    path = Path(destination).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    return path.open(mode, encoding="utf-8"), True


def _format_items(
    title: str,
    items: tuple[dict, ...] | list[dict],
    value_fields: tuple[str, ...],
) -> list[str]:
    lines = [title]
    if not items:
        lines.append("  No data")
        return lines

    for item in items:
        value = next(
            (item[field] for field in value_fields if field in item),
            "UNKNOWN",
        )
        lines.append(f"  {value}: {item.get('count', 0)}")
    return lines


def format_report_text(result: ReportResult) -> str:
    """Render a complete human-readable IDS security report."""
    summary = result.summary
    severity = result.severity_distribution
    lines = [
        "IDS SECURITY REPORT",
        f"Period: {result.period.from_time} -> {result.period.to_time}",
        f"Total alert groups: {summary.get('total_alerts', 0)}",
        f"Total count: {summary.get('total_count', 0)}",
        (
            "Severity: "
            f"Critical={severity.get('CRITICAL', 0)} | "
            f"High={severity.get('HIGH', 0)} | "
            f"Medium={severity.get('MEDIUM', 0)} | "
            f"Low={severity.get('LOW', 0)}"
        ),
    ]
    lines.extend(_format_items("Top SID", result.top_sids, ("sid",)))
    lines.extend(
        _format_items("Top classtype", result.top_classtypes, ("classtype",))
    )
    lines.extend(
        _format_items("Top source IP", result.top_source_ips, ("src_ip",))
    )
    lines.extend(
        _format_items(
            "Top destination IP",
            result.top_destination_ips,
            ("dst_ip",),
        )
    )
    lines.extend(
        _format_items(
            "Transport protocol",
            result.transport_protocols,
            ("protocol",),
        )
    )
    lines.extend(
        _format_items(
            "Application protocol",
            result.application_protocols,
            ("application_protocol",),
        )
    )
    lines.append("Alerts by time")
    if result.time_series:
        lines.extend(
            f"  {item.get('timestamp', 'UNKNOWN')}: {item.get('count', 0)}"
            for item in result.time_series
        )
    else:
        lines.append("  No data")
    return "\n".join(lines)


def format_report_json(result: ReportResult, *, indent: int = 2) -> str:
    """Render the stable JSON report shape."""
    return json.dumps(
        result.to_dict(),
        ensure_ascii=False,
        indent=indent,
    )


class ReportFormatter:
    """Facade exposing both report formats from one ReportResult."""

    @staticmethod
    def to_text(result: ReportResult) -> str:
        return format_report_text(result)

    @staticmethod
    def to_json(result: ReportResult, *, indent: int = 2) -> str:
        return format_report_json(result, indent=indent)

    @staticmethod
    def write_text(result: ReportResult, destination: str | Path | TextIO) -> None:
        output, owned = _open_destination(destination, "w")
        try:
            output.write(format_report_text(result) + "\n")
            output.flush()
        finally:
            if owned:
                output.close()

    @staticmethod
    def write_json(
        result: ReportResult,
        destination: str | Path | TextIO,
        *,
        indent: int = 2,
    ) -> None:
        output, owned = _open_destination(destination, "w")
        try:
            output.write(format_report_json(result, indent=indent) + "\n")
            output.flush()
        finally:
            if owned:
                output.close()


def write_report_text(result: ReportResult, destination: str | Path | TextIO) -> None:
    """Write a human-readable report to a path or text stream."""
    ReportFormatter.write_text(result, destination)


def write_report_json(
    result: ReportResult,
    destination: str | Path | TextIO,
    *,
    indent: int = 2,
) -> None:
    """Write a machine-readable report to a path or text stream."""
    ReportFormatter.write_json(result, destination, indent=indent)


__all__ = [
    "ReportFormatter",
    "format_report_json",
    "format_report_text",
    "write_report_json",
    "write_report_text",
]
