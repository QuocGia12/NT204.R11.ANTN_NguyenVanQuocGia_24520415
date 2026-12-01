"""Alert configuration and data contracts for BT4.

This package intentionally contains no rule-matching logic.  It receives
normalized detection-event data at its public boundary.
"""

from .config import AlertConfig
from .models import (
    Alert,
    AlertOccurrence,
    AlertQuery,
    IngestResult,
    IngestStatus,
)
from .severity import (
    DEFAULT_PRIORITY_TO_SEVERITY,
    SEVERITY_ORDER,
    Severity,
    meets_minimum,
    normalize_severity,
    resolve_severity,
    severity_rank,
)

__all__ = [
    "Alert",
    "AlertConfig",
    "AlertOccurrence",
    "AlertQuery",
    "DEFAULT_PRIORITY_TO_SEVERITY",
    "IngestResult",
    "IngestStatus",
    "SEVERITY_ORDER",
    "Severity",
    "meets_minimum",
    "normalize_severity",
    "resolve_severity",
    "severity_rank",
]
