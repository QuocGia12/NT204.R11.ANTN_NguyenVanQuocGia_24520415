"""Configuration contract for Alert and Report integration."""

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping

from .severity import Severity, normalize_severity


SUPPORTED_STORAGE_TYPES = frozenset({"sqlite", "jsonl"})


def _normalize_severity_set(values: Any) -> frozenset[Severity]:
    if values is None:
        return frozenset()
    return frozenset(normalize_severity(value) for value in values)


def _normalize_string_set(values: Any, *, upper: bool = False) -> frozenset[str]:
    if values is None:
        return frozenset()
    result = set()
    for value in values:
        text = str(value).strip()
        if text:
            result.add(text.upper() if upper else text)
    return frozenset(result)


@dataclass(frozen=True)
class AlertConfig:
    """Validated configuration shared by Alert Manager and Report setup.

    This is the configuration layer for normalization/filtering.  Storage,
    aggregation and report generation are implemented in later BT4 steps.
    """

    priority_to_severity: Mapping[int, Severity | str] = field(
        default_factory=lambda: MappingProxyType(
            {
                1: Severity.CRITICAL,
                2: Severity.HIGH,
                3: Severity.MEDIUM,
                4: Severity.LOW,
            }
        )
    )
    default_severity: Severity | str = Severity.LOW
    min_severity: Severity | str | None = None
    allowed_severities: frozenset[Severity | str] = frozenset()
    suppressed_sids: frozenset[int] = frozenset()
    source_ips: frozenset[str] = frozenset()
    destination_ips: frozenset[str] = frozenset()
    protocols: frozenset[str] = frozenset()
    aggregation_enabled: bool = True
    aggregation_window_seconds: float = 300.0
    storage_path: str = "alerts.sqlite"
    storage_type: str = "sqlite"
    alert_output_path: str | None = None
    top_n: int = 10

    def __post_init__(self) -> None:
        mapping: dict[int, Severity] = {}
        for key, value in self.priority_to_severity.items():
            try:
                threshold = int(key)
            except (TypeError, ValueError) as exc:
                raise ValueError("priority mapping keys must be integers") from exc
            if threshold <= 0:
                raise ValueError("priority mapping thresholds must be positive")
            mapping[threshold] = normalize_severity(value)
        if not mapping:
            raise ValueError("priority_to_severity must not be empty")
        object.__setattr__(self, "priority_to_severity", MappingProxyType(mapping))

        object.__setattr__(
            self,
            "default_severity",
            normalize_severity(self.default_severity),
        )
        if self.min_severity is not None:
            object.__setattr__(self, "min_severity", normalize_severity(self.min_severity))
        object.__setattr__(
            self,
            "allowed_severities",
            _normalize_severity_set(self.allowed_severities),
        )

        try:
            sids = frozenset(int(sid) for sid in self.suppressed_sids)
        except (TypeError, ValueError) as exc:
            raise ValueError("suppressed_sids must contain integers") from exc
        if any(sid <= 0 for sid in sids):
            raise ValueError("suppressed_sids must contain positive integers")
        object.__setattr__(self, "suppressed_sids", sids)

        object.__setattr__(self, "source_ips", _normalize_string_set(self.source_ips))
        object.__setattr__(
            self,
            "destination_ips",
            _normalize_string_set(self.destination_ips),
        )
        object.__setattr__(self, "protocols", _normalize_string_set(self.protocols, upper=True))

        if self.aggregation_window_seconds <= 0:
            raise ValueError("aggregation_window_seconds must be positive")
        if self.storage_type.lower() not in SUPPORTED_STORAGE_TYPES:
            allowed = ", ".join(sorted(SUPPORTED_STORAGE_TYPES))
            raise ValueError(f"unsupported storage_type; expected {allowed}")
        if not str(self.storage_path).strip():
            raise ValueError("storage_path must not be empty")
        if self.top_n <= 0:
            raise ValueError("top_n must be positive")

        object.__setattr__(self, "storage_type", self.storage_type.lower())

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe configuration summary."""
        return {
            "priority_to_severity": {
                str(key): value.value
                for key, value in self.priority_to_severity.items()
            },
            "default_severity": self.default_severity.value,
            "min_severity": self.min_severity.value if self.min_severity else None,
            "allowed_severities": sorted(value.value for value in self.allowed_severities),
            "suppressed_sids": sorted(self.suppressed_sids),
            "source_ips": sorted(self.source_ips),
            "destination_ips": sorted(self.destination_ips),
            "protocols": sorted(self.protocols),
            "aggregation_enabled": self.aggregation_enabled,
            "aggregation_window_seconds": self.aggregation_window_seconds,
            "storage_path": self.storage_path,
            "storage_type": self.storage_type,
            "alert_output_path": self.alert_output_path,
            "top_n": self.top_n,
        }
