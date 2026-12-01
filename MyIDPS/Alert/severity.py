"""Central severity vocabulary and priority mapping for Alert Module."""

from enum import Enum
from types import MappingProxyType
from typing import Mapping, Any


class Severity(str, Enum):
    """Severity values exposed by Alert and Report modules."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


# The order is also the order used when rendering a report.
SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
)

SEVERITY_RANK: Mapping[Severity, int] = MappingProxyType(
    {
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
)

# A threshold mapping is used: priorities above 4 use the priority-4 rule.
DEFAULT_PRIORITY_TO_SEVERITY: Mapping[int, Severity] = MappingProxyType(
    {
        1: Severity.CRITICAL,
        2: Severity.HIGH,
        3: Severity.MEDIUM,
        4: Severity.LOW,
    }
)


def normalize_severity(value: Any) -> Severity:
    """Convert a string or ``Severity`` to the canonical enum."""
    if isinstance(value, Severity):
        return value

    text = str(value).strip().upper()
    try:
        return Severity(text)
    except ValueError as exc:
        allowed = ", ".join(item.value for item in SEVERITY_ORDER)
        raise ValueError(f"unsupported severity {value!r}; expected {allowed}") from exc


def severity_rank(value: Severity | str) -> int:
    """Return a numeric rank where CRITICAL is higher than LOW."""
    return SEVERITY_RANK[normalize_severity(value)]


def meets_minimum(value: Severity | str, minimum: Severity | str | None) -> bool:
    """Return whether ``value`` is at or above an optional threshold."""
    if minimum is None:
        return True
    return severity_rank(value) >= severity_rank(minimum)


def resolve_severity(
    priority: int | None,
    mapping: Mapping[int, Severity | str] = DEFAULT_PRIORITY_TO_SEVERITY,
    default: Severity | str = Severity.LOW,
) -> Severity:
    """Map a rule priority to one canonical severity.

    The greatest configured threshold not greater than ``priority`` is used.
    Therefore the default mapping treats priority 1/2/3/4+ as
    CRITICAL/HIGH/MEDIUM/LOW.  Missing or non-positive priorities use the
    configured default severity.
    """
    default_value = normalize_severity(default)
    if priority is None:
        return default_value

    try:
        normalized_priority = int(priority)
    except (TypeError, ValueError):
        return default_value

    thresholds = sorted((int(key), value) for key, value in mapping.items())
    selected: Severity | None = None
    for threshold, severity in thresholds:
        if threshold <= normalized_priority:
            selected = normalize_severity(severity)
        else:
            break
    return selected or default_value
