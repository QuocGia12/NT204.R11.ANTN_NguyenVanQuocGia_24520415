"""Report data contracts for BT4.

Querying, aggregation and rendering are intentionally added in later steps.
"""

from .models import ReportPeriod, ReportRequest, ReportResult

__all__ = ["ReportPeriod", "ReportRequest", "ReportResult"]
