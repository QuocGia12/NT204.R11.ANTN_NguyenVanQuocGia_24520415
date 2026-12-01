"""Human-readable and JSON Lines output for persisted alerts."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Iterable, TextIO

from .models import Alert


def _endpoint(ip: str, port: int | None) -> str:
    return f"{ip}:{port}" if port is not None else ip


def format_alert(alert: Alert) -> str:
    """Format one alert group as a compact operator-facing line."""
    source = _endpoint(alert.src_ip, alert.src_port)
    destination = _endpoint(alert.dst_ip, alert.dst_port)
    return (
        f"[{alert.severity.value}] {alert.alert_id} "
        f"SID={alert.sid} {source} -> {destination} "
        f"{alert.protocol} count={alert.count} last_seen={alert.last_seen} "
        f"msg={alert.msg}"
    )


class AlertOutput:
    """Emit compact alert updates to an optional stream and/or text file."""

    def __init__(
        self,
        stream: TextIO | None = None,
        file_path: str | Path | None = None,
    ):
        self.stream = stream
        self.file_path = str(file_path) if file_path is not None else None
        self._file: TextIO | None = None
        if self.file_path:
            path = Path(self.file_path).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file = path.open("a", encoding="utf-8")

    def emit(self, alert: Alert) -> str:
        """Write one short alert update and return the rendered line."""
        line = format_alert(alert)
        if self.stream is not None:
            self.stream.write(line + "\n")
            self.stream.flush()
        if self._file is not None:
            self._file.write(line + "\n")
            self._file.flush()
        return line

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    def __enter__(self) -> "AlertOutput":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()


def _open_destination(destination: str | Path | TextIO, mode: str):
    if hasattr(destination, "write"):
        return destination, False
    path = Path(destination).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    return path.open(mode, encoding="utf-8"), True


def write_alert_jsonl(
    alerts: Iterable[Alert],
    destination: str | Path | TextIO,
) -> int:
    """Write one JSON-safe Alert Object per line and return line count."""
    output, owned = _open_destination(destination, "w")
    count = 0
    try:
        for alert in alerts:
            output.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")
            count += 1
        output.flush()
    finally:
        if owned:
            output.close()
    return count


def write_alert_text(
    alerts: Iterable[Alert],
    destination: str | Path | TextIO,
) -> int:
    """Write compact human-readable alert lines and return line count."""
    output, owned = _open_destination(destination, "w")
    count = 0
    try:
        for alert in alerts:
            output.write(format_alert(alert) + "\n")
            count += 1
        output.flush()
    finally:
        if owned:
            output.close()
    return count


def print_alert(alert: Alert) -> None:
    """Print one compact alert line to stdout."""
    print(format_alert(alert), file=sys.stdout, flush=True)


__all__ = [
    "AlertOutput",
    "format_alert",
    "print_alert",
    "write_alert_jsonl",
    "write_alert_text",
]
