"""Report data contracts for BT4.

Querying, aggregation and rendering are intentionally added in later steps.
"""

from .models import ReportPeriod, ReportRequest, ReportResult
from .generator import ReportGenerator

__all__ = ["ReportGenerator", "ReportPeriod", "ReportRequest", "ReportResult"]
