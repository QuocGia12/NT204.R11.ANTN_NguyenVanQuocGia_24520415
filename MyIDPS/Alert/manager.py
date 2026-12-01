"""Alert Manager orchestration for normalization, filtering and persistence."""

from __future__ import annotations

from typing import Any, Iterable

from .config import AlertConfig
from .filtering import AlertFilter
from .models import Alert, IngestResult, IngestStatus
from .output import AlertOutput, write_alert_jsonl, write_alert_text
from .repository import AlertRepository


class AlertManager:
    """Turn Detection Events into filtered and persisted Alert groups."""

    def __init__(
        self,
        config: AlertConfig,
        repository: AlertRepository | None = None,
        output: AlertOutput | None = None,
    ):
        if config.storage_type != "sqlite":
            raise ValueError(
                "AlertManager currently supports only storage_type='sqlite'"
            )
        self.config = config
        self.filter = AlertFilter(config)
        self.repository = repository or AlertRepository(config.storage_path)
        self._owns_repository = repository is None
        self.output = output
        self._owns_output = False
        if self.output is None and config.alert_output_path:
            self.output = AlertOutput(file_path=config.alert_output_path)
            self._owns_output = True

    def ingest(
        self,
        event: Any,
        application_protocol: Any = None,
    ) -> IngestResult:
        """Process one Detection Event without raising for bad event data."""
        decision = self.filter.evaluate_event(
            event,
            application_protocol=application_protocol,
        )
        if decision.status is not IngestStatus.ACCEPTED:
            return IngestResult(
                status=decision.status,
                reason=decision.reason,
            )

        # The repository accepts FilterDecision directly and uses its resolved
        # severity, so a severity policy cannot accidentally be recomputed.
        alert = self.repository.save_or_aggregate(decision, self.config)
        if self.output is not None:
            self.output.emit(alert)
        return IngestResult(status=IngestStatus.ACCEPTED, alert=alert)

    def ingest_many(
        self,
        events: Iterable[Any],
        application_protocol: Any = None,
    ) -> tuple[IngestResult, ...]:
        """Process a sequence while preserving one result per input event."""
        return tuple(
            self.ingest(event, application_protocol=application_protocol)
            for event in events
        )

    def export_jsonl(
        self,
        destination: Any,
        query=None,
    ) -> int:
        """Export persisted alert groups as JSON Lines."""
        return write_alert_jsonl(
            self.repository.export_alerts(query),
            destination,
        )

    def export_text(self, destination: Any, query=None) -> int:
        """Export persisted alert groups as compact text lines."""
        return write_alert_text(
            self.repository.export_alerts(query),
            destination,
        )

    def close(self) -> None:
        if self._owns_output and self.output is not None:
            self.output.close()
        if self._owns_repository:
            self.repository.close()

    def __enter__(self) -> "AlertManager":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()


__all__ = ["AlertManager"]
