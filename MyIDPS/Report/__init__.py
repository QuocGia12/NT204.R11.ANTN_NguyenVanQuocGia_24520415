"""Report data contracts for BT4.

Querying, aggregation and rendering are intentionally added in later steps.
"""

from .models import ReportPeriod, ReportRequest, ReportResult
from .generator import ReportGenerator
from .formatter import (
    ReportFormatter,
    format_report_json,
    format_report_text,
    write_report_json,
    write_report_text,
)

__all__ = [
    "ReportFormatter",
    "ReportGenerator",
    "ReportPeriod",
    "ReportRequest",
    "ReportResult",
    "format_report_json",
    "format_report_text",
    "write_report_json",
    "write_report_text",
]
