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
from .filtering import AlertFilter, FilterDecision, filter_event
from .manager import AlertManager
from .output import (
    AlertOutput,
    format_alert,
    print_alert,
    write_alert_jsonl,
    write_alert_text,
)
from .repository import AlertRepository
from .normalize import (
    NormalizationError,
    NormalizationResult,
    NormalizedDetectionEvent,
    normalize_application_protocol,
    normalize_detection_event,
    normalize_event,
    normalize_ip,
    normalize_port,
    normalize_priority,
    normalize_protocol,
    normalize_revision,
    normalize_sid,
    normalize_timestamp,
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
    "AlertFilter",
    "AlertManager",
    "AlertOutput",
    "AlertRepository",
    "AlertOccurrence",
    "AlertQuery",
    "DEFAULT_PRIORITY_TO_SEVERITY",
    "IngestResult",
    "IngestStatus",
    "FilterDecision",
    "NormalizationError",
    "NormalizationResult",
    "NormalizedDetectionEvent",
    "SEVERITY_ORDER",
    "Severity",
    "meets_minimum",
    "normalize_severity",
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
    "filter_event",
    "format_alert",
    "print_alert",
    "write_alert_jsonl",
    "write_alert_text",
    "resolve_severity",
    "severity_rank",
]
