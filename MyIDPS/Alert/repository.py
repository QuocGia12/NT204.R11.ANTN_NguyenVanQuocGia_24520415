"""SQLite persistence for Alert groups and accepted occurrences."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable
import uuid

from .config import AlertConfig
from .filtering import FilterDecision
from .models import Alert, AlertOccurrence, AlertQuery, IngestStatus
from .normalize import NormalizedDetectionEvent, normalize_timestamp
from .severity import Severity, resolve_severity


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS alert_groups (
    alert_id TEXT PRIMARY KEY,
    aggregation_key TEXT NOT NULL,
    sid INTEGER NOT NULL,
    rev INTEGER,
    msg TEXT NOT NULL,
    classtype TEXT,
    priority INTEGER,
    severity TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER,
    protocol TEXT NOT NULL,
    application_protocol TEXT NOT NULL,
    flow_id TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    count INTEGER NOT NULL CHECK (count > 0),
    metadata_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_occurrences (
    occurrence_id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    event_timestamp TEXT NOT NULL,
    sid INTEGER NOT NULL,
    classtype TEXT,
    severity TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER,
    protocol TEXT NOT NULL,
    application_protocol TEXT NOT NULL,
    flow_id TEXT,
    metadata_json TEXT,
    FOREIGN KEY(alert_id) REFERENCES alert_groups(alert_id)
);

CREATE INDEX IF NOT EXISTS idx_alert_groups_key_last_seen
    ON alert_groups(aggregation_key, last_seen);
CREATE INDEX IF NOT EXISTS idx_alert_groups_period
    ON alert_groups(first_seen, last_seen);
CREATE INDEX IF NOT EXISTS idx_alert_groups_severity_sid
    ON alert_groups(severity, sid);
CREATE INDEX IF NOT EXISTS idx_alert_occurrences_timestamp
    ON alert_occurrences(event_timestamp);
CREATE INDEX IF NOT EXISTS idx_alert_occurrences_sid_time
    ON alert_occurrences(sid, event_timestamp);
CREATE INDEX IF NOT EXISTS idx_alert_occurrences_severity_time
    ON alert_occurrences(severity, event_timestamp);
CREATE INDEX IF NOT EXISTS idx_alert_occurrences_src_time
    ON alert_occurrences(src_ip, event_timestamp);
CREATE INDEX IF NOT EXISTS idx_alert_occurrences_dst_time
    ON alert_occurrences(dst_ip, event_timestamp);
CREATE INDEX IF NOT EXISTS idx_alert_occurrences_protocol_time
    ON alert_occurrences(protocol, event_timestamp);
CREATE INDEX IF NOT EXISTS idx_alert_occurrences_app_protocol_time
    ON alert_occurrences(application_protocol, event_timestamp);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _timestamp(value: str) -> datetime:
    normalized = normalize_timestamp(value)
    return datetime.fromisoformat(normalized[:-1] + "+00:00")


def _metadata_json(metadata: Any) -> str:
    if metadata is None:
        return "{}"
    try:
        return json.dumps(metadata, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return json.dumps({"value": str(metadata)}, ensure_ascii=False)


def _metadata_from_json(value: Any) -> dict[str, Any]:
    if not value:
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {"raw": str(value)}
    return parsed if isinstance(parsed, dict) else {"value": parsed}


def _new_alert_id() -> str:
    return f"A{uuid.uuid4().hex}"


def _aggregation_key(event: NormalizedDetectionEvent) -> str:
    """Build the BT4 minimum key: SID + source IP + destination IP."""
    return json.dumps(
        [event.sid, event.src_ip, event.dst_ip],
        ensure_ascii=False,
        separators=(",", ":"),
    )


class AlertRepository:
    """Persist alert groups and accepted normalized event occurrences."""

    def __init__(self, path: str | Path = "alerts.sqlite"):
        self.path = str(path)
        if self.path != ":memory:":
            parent = Path(self.path).expanduser().parent
            if str(parent) not in {"", "."}:
                parent.mkdir(parents=True, exist_ok=True)

        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.initialize_schema()

    def initialize_schema(self) -> None:
        """Create tables and indexes safely when the repository is opened."""
        self.connection.executescript(SCHEMA_SQL)
        self.connection.commit()

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> "AlertRepository":
        return self

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> None:
        self.close()

    @staticmethod
    def aggregation_key(event: NormalizedDetectionEvent) -> str:
        return _aggregation_key(event)

    def save_or_aggregate(
        self,
        event: NormalizedDetectionEvent | FilterDecision,
        config: AlertConfig,
        severity: Severity | str | None = None,
    ) -> Alert:
        """Persist one accepted event and return its current Alert group.

        ``FilterDecision`` is accepted directly for convenient integration
        with Bước 3.  A normalized event is also accepted; in that case
        severity is resolved from its priority and ``config``.
        """
        if config.storage_type != "sqlite":
            raise ValueError(
                "AlertRepository currently supports only storage_type='sqlite'"
            )

        normalized_event, resolved_severity = self._accepted_event_and_severity(
            event,
            config,
            severity,
        )
        event_timestamp = normalize_timestamp(normalized_event.timestamp)
        aggregation_key = _aggregation_key(normalized_event)
        now = _utc_now()

        with self.connection:
            group_row = None
            if config.aggregation_enabled:
                group_row = self._find_aggregate_group(
                    aggregation_key,
                    event_timestamp,
                    config.aggregation_window_seconds,
                )

            if group_row is None:
                alert_id = self._create_group(
                    normalized_event,
                    resolved_severity,
                    aggregation_key,
                    event_timestamp,
                    now,
                )
                count = 1
                first_seen = event_timestamp
                last_seen = event_timestamp
            else:
                alert_id = str(group_row["alert_id"])
                count = int(group_row["count"]) + 1
                first_seen = min(str(group_row["first_seen"]), event_timestamp)
                last_seen = max(str(group_row["last_seen"]), event_timestamp)
                self.connection.execute(
                    """
                    UPDATE alert_groups
                       SET first_seen = ?, last_seen = ?, count = ?, updated_at = ?
                     WHERE alert_id = ?
                    """,
                    (first_seen, last_seen, count, now, alert_id),
                )

            self.connection.execute(
                """
                INSERT INTO alert_occurrences (
                    alert_id, event_timestamp, sid, classtype, severity,
                    src_ip, src_port, dst_ip, dst_port, protocol,
                    application_protocol, flow_id, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    event_timestamp,
                    normalized_event.sid,
                    normalized_event.classtype,
                    resolved_severity.value,
                    normalized_event.src_ip,
                    normalized_event.src_port,
                    normalized_event.dst_ip,
                    normalized_event.dst_port,
                    normalized_event.protocol,
                    normalized_event.application_protocol,
                    normalized_event.flow_id,
                    _metadata_json(normalized_event.metadata),
                ),
            )

            row = self.connection.execute(
                "SELECT * FROM alert_groups WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if row is None:  # Defensive guard; transaction will rollback on error.
                raise RuntimeError(f"alert group {alert_id} disappeared after write")
            return self._row_to_alert(row)

    @staticmethod
    def _accepted_event_and_severity(
        event: NormalizedDetectionEvent | FilterDecision,
        config: AlertConfig,
        severity: Severity | str | None,
    ) -> tuple[NormalizedDetectionEvent, Severity]:
        if isinstance(event, FilterDecision):
            if event.status is not IngestStatus.ACCEPTED:
                raise ValueError("only accepted filter decisions can be stored")
            if event.event is None or event.severity is None:
                raise ValueError("accepted filter decision has no event/severity")
            return event.event, event.severity

        if not isinstance(event, NormalizedDetectionEvent):
            raise TypeError("repository expects NormalizedDetectionEvent or FilterDecision")
        resolved = resolve_severity(
            event.priority,
            mapping=config.priority_to_severity,
            default=config.default_severity,
        )
        if severity is not None:
            from .severity import normalize_severity

            resolved = normalize_severity(severity)
        return event, resolved

    def _find_aggregate_group(
        self,
        aggregation_key: str,
        event_timestamp: str,
        window_seconds: float,
    ) -> sqlite3.Row | None:
        event_time = _timestamp(event_timestamp)
        rows = self.connection.execute(
            """
            SELECT * FROM alert_groups
             WHERE aggregation_key = ?
             ORDER BY last_seen DESC, alert_id DESC
            """,
            (aggregation_key,),
        ).fetchall()
        for row in rows:
            first = _timestamp(str(row["first_seen"]))
            last = _timestamp(str(row["last_seen"]))
            if event_time < first:
                distance = (first - event_time).total_seconds()
            elif event_time > last:
                distance = (event_time - last).total_seconds()
            else:
                distance = 0
            if distance <= window_seconds:
                return row
        return None

    def _create_group(
        self,
        event: NormalizedDetectionEvent,
        severity: Severity,
        aggregation_key: str,
        event_timestamp: str,
        now: str,
    ) -> str:
        alert_id = _new_alert_id()
        self.connection.execute(
            """
            INSERT INTO alert_groups (
                alert_id, aggregation_key, sid, rev, msg, classtype, priority,
                severity, src_ip, src_port, dst_ip, dst_port, protocol,
                application_protocol, flow_id, first_seen, last_seen, count,
                metadata_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                aggregation_key,
                event.sid,
                event.rev,
                event.msg,
                event.classtype,
                event.priority,
                severity.value,
                event.src_ip,
                event.src_port,
                event.dst_ip,
                event.dst_port,
                event.protocol,
                event.application_protocol,
                event.flow_id,
                event_timestamp,
                event_timestamp,
                1,
                _metadata_json(event.metadata),
                now,
                now,
            ),
        )
        return alert_id

    def get_alert(self, alert_id: str) -> Alert | None:
        row = self.connection.execute(
            "SELECT * FROM alert_groups WHERE alert_id = ?",
            (str(alert_id),),
        ).fetchone()
        return self._row_to_alert(row) if row else None

    def query_alerts(self, query: AlertQuery | None = None) -> tuple[Alert, ...]:
        """Query groups, optionally by period and alert dimensions."""
        query = query or AlertQuery()
        clauses, parameters = self._group_filters(query)
        sql = "SELECT * FROM alert_groups"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY last_seen DESC, alert_id DESC"
        if query.limit is not None:
            sql += " LIMIT ?"
            parameters.append(int(query.limit))
        rows = self.connection.execute(sql, parameters).fetchall()
        return tuple(self._row_to_alert(row) for row in rows)

    def query_occurrences(
        self,
        query: AlertQuery | None = None,
    ) -> tuple[AlertOccurrence, ...]:
        """Query accepted event occurrences using the same dimension filters."""
        query = query or AlertQuery()
        clauses, parameters = self._occurrence_filters(query)
        sql = "SELECT * FROM alert_occurrences"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY event_timestamp ASC, occurrence_id ASC"
        if query.limit is not None:
            sql += " LIMIT ?"
            parameters.append(int(query.limit))
        rows = self.connection.execute(sql, parameters).fetchall()
        return tuple(self._row_to_occurrence(row) for row in rows)

    def count_alerts(self, query: AlertQuery | None = None) -> int:
        """Count distinct alert groups touched by matching occurrences."""
        query = query or AlertQuery()
        clauses, parameters = self._occurrence_filters(query)
        sql = "SELECT COUNT(DISTINCT alert_id) FROM alert_occurrences"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        value = self.connection.execute(sql, parameters).fetchone()[0]
        return int(value)

    def export_alerts(self, query: AlertQuery | None = None) -> tuple[Alert, ...]:
        """Return alert groups for a later JSON Lines/console exporter."""
        return self.query_alerts(query)

    @staticmethod
    def _query_time(value: str | None, field_name: str) -> str | None:
        if value is None:
            return None
        try:
            return normalize_timestamp(value)
        except ValueError as exc:
            raise ValueError(f"invalid {field_name}: {exc}") from exc

    def _normalized_period(self, query: AlertQuery) -> tuple[str | None, str | None]:
        from_time = self._query_time(query.from_time, "from_time")
        to_time = self._query_time(query.to_time, "to_time")
        if from_time is not None and to_time is not None and from_time >= to_time:
            raise ValueError("from_time must be earlier than to_time")
        return from_time, to_time

    def _group_filters(self, query: AlertQuery) -> tuple[list[str], list[Any]]:
        from_time, to_time = self._normalized_period(query)
        clauses: list[str] = []
        parameters: list[Any] = []
        if from_time is not None:
            clauses.append("last_seen >= ?")
            parameters.append(from_time)
        if to_time is not None:
            clauses.append("first_seen < ?")
            parameters.append(to_time)
        self._append_common_filters(clauses, parameters, query, "alert_groups")
        return clauses, parameters

    def _occurrence_filters(self, query: AlertQuery) -> tuple[list[str], list[Any]]:
        from_time, to_time = self._normalized_period(query)
        clauses: list[str] = []
        parameters: list[Any] = []
        if from_time is not None:
            clauses.append("event_timestamp >= ?")
            parameters.append(from_time)
        if to_time is not None:
            clauses.append("event_timestamp < ?")
            parameters.append(to_time)
        self._append_common_filters(clauses, parameters, query, "alert_occurrences")
        return clauses, parameters

    @staticmethod
    def _append_common_filters(
        clauses: list[str],
        parameters: list[Any],
        query: AlertQuery,
        table: str,
    ) -> None:
        if query.severity is not None:
            clauses.append(f"{table}.severity = ?")
            parameters.append(query.severity.value)
        if query.sid is not None:
            clauses.append(f"{table}.sid = ?")
            parameters.append(int(query.sid))
        if query.src_ip is not None:
            clauses.append(f"{table}.src_ip = ?")
            parameters.append(query.src_ip)
        if query.dst_ip is not None:
            clauses.append(f"{table}.dst_ip = ?")
            parameters.append(query.dst_ip)
        if query.protocol is not None:
            clauses.append(f"{table}.protocol = ?")
            parameters.append(query.protocol)
        if query.application_protocol is not None:
            clauses.append(f"{table}.application_protocol = ?")
            parameters.append(query.application_protocol)

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> Alert:
        return Alert(
            alert_id=str(row["alert_id"]),
            sid=int(row["sid"]),
            msg=str(row["msg"]),
            severity=str(row["severity"]),
            src_ip=str(row["src_ip"]),
            dst_ip=str(row["dst_ip"]),
            protocol=str(row["protocol"]),
            first_seen=str(row["first_seen"]),
            last_seen=str(row["last_seen"]),
            count=int(row["count"]),
            rev=int(row["rev"]) if row["rev"] is not None else None,
            classtype=row["classtype"],
            priority=int(row["priority"]) if row["priority"] is not None else None,
            src_port=int(row["src_port"]) if row["src_port"] is not None else None,
            dst_port=int(row["dst_port"]) if row["dst_port"] is not None else None,
            application_protocol=str(row["application_protocol"]),
            flow_id=row["flow_id"],
            aggregation_key=str(row["aggregation_key"]),
            metadata=_metadata_from_json(row["metadata_json"]),
        )

    @staticmethod
    def _row_to_occurrence(row: sqlite3.Row) -> AlertOccurrence:
        return AlertOccurrence(
            occurrence_id=int(row["occurrence_id"]),
            alert_id=str(row["alert_id"]),
            event_timestamp=str(row["event_timestamp"]),
            sid=int(row["sid"]),
            classtype=row["classtype"],
            severity=str(row["severity"]),
            src_ip=str(row["src_ip"]),
            src_port=int(row["src_port"]) if row["src_port"] is not None else None,
            dst_ip=str(row["dst_ip"]),
            dst_port=int(row["dst_port"]) if row["dst_port"] is not None else None,
            protocol=str(row["protocol"]),
            application_protocol=str(row["application_protocol"]),
            flow_id=row["flow_id"],
            metadata=_metadata_from_json(row["metadata_json"]),
        )


__all__ = ["AlertRepository", "SCHEMA_SQL"]
