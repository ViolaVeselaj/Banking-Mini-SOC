"""Structured alert generation, SQLite persistence, and CSV export."""

from __future__ import annotations

import csv
import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable

from src.detection import Detection

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATABASE_PATH = PROJECT_ROOT / "database" / "banking_soc.db"
DEFAULT_CSV_PATH = PROJECT_ROOT / "results" / "alerts.csv"
ALERT_STATUS_OPEN = "OPEN"
ALLOWED_SEVERITIES = {"LOW", "MEDIUM", "HIGH"}
CSV_FIELDS = (
    "alert_id",
    "timestamp",
    "source_ip",
    "username",
    "detection_rule_id",
    "detection_rule_name",
    "related_event_count",
    "severity",
    "status",
    "supporting_event_ids",
)


@dataclass(frozen=True)
class SecurityAlert:
    """A reproducibly identified alert with supporting event references."""

    alert_id: str
    timestamp: datetime
    source_ip: str
    username: str
    detection_rule_id: str
    detection_rule_name: str
    related_event_count: int
    severity: str
    status: str
    supporting_event_ids: tuple[int, ...]


def _stable_alert_id(detection: Detection) -> str:
    """Return a deterministic ID for the complete detection and its evidence."""
    canonical_payload = {
        "timestamp": detection.timestamp.isoformat(timespec="microseconds"),
        "source_ip": detection.source_ip,
        "username": detection.username,
        "rule_id": detection.rule_id,
        "rule_name": detection.rule_name,
        "severity": detection.severity.upper(),
        "related_event_count": detection.related_event_count,
        "evidence_event_ids": sorted(detection.evidence_event_ids),
    }
    digest = hashlib.sha256(
        json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return f"ALT-{digest[:32]}"


def generate_alerts(detections: Iterable[Detection]) -> list[SecurityAlert]:
    """Convert engine detections to validated structured alerts."""
    alerts: list[SecurityAlert] = []
    for detection in detections:
        severity = detection.severity.upper()
        evidence_ids = tuple(sorted(set(detection.evidence_event_ids)))
        if severity not in ALLOWED_SEVERITIES:
            raise ValueError(f"Unsupported alert severity: {detection.severity}")
        if not evidence_ids:
            raise ValueError("Every security alert must have supporting event evidence")
        if detection.related_event_count != len(evidence_ids):
            raise ValueError("Detection evidence count does not match its related event count")
        alerts.append(
            SecurityAlert(
                alert_id=_stable_alert_id(detection),
                timestamp=detection.timestamp,
                source_ip=detection.source_ip,
                username=detection.username,
                detection_rule_id=detection.rule_id,
                detection_rule_name=detection.rule_name,
                related_event_count=detection.related_event_count,
                severity=severity,
                status=ALERT_STATUS_OPEN,
                supporting_event_ids=evidence_ids,
            )
        )
    return alerts


def _connect(database_path: Path) -> sqlite3.Connection:
    """Open SQLite with foreign-key checks enabled for this connection."""
    database_path = Path(database_path).resolve()
    if not database_path.is_file():
        raise FileNotFoundError(f"Authentication database not found: {database_path}")
    connection = sqlite3.connect(database_path)
    connection.execute("PRAGMA foreign_keys = ON")
    if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
        connection.close()
        raise sqlite3.DatabaseError("SQLite foreign key enforcement could not be enabled")
    return connection


def initialize_alert_tables(database_path: Path = DEFAULT_DATABASE_PATH) -> None:
    """Create alert tables if needed without changing authentication records."""
    connection = _connect(database_path)
    try:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS security_alerts (
                    alert_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    username TEXT NOT NULL,
                    detection_rule_id TEXT NOT NULL,
                    detection_rule_name TEXT NOT NULL,
                    related_event_count INTEGER NOT NULL CHECK (related_event_count > 0),
                    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH')),
                    status TEXT NOT NULL DEFAULT 'OPEN'
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alert_evidence (
                    alert_id TEXT NOT NULL,
                    event_id INTEGER NOT NULL,
                    PRIMARY KEY (alert_id, event_id),
                    FOREIGN KEY (alert_id) REFERENCES security_alerts(alert_id)
                        ON DELETE CASCADE,
                    FOREIGN KEY (event_id) REFERENCES authentication_events(event_id)
                        ON DELETE RESTRICT
                )
                """
            )
    finally:
        connection.close()


def persist_alerts(
    alerts: Iterable[SecurityAlert], database_path: Path = DEFAULT_DATABASE_PATH
) -> int:
    """Idempotently insert alerts and evidence in one transaction.

    Returns the number of newly inserted alert rows. Stable IDs and database
    uniqueness constraints make repeated runs against the same detections safe.
    """
    alert_list = list(alerts)
    initialize_alert_tables(database_path)
    connection = _connect(database_path)
    inserted = 0
    try:
        with connection:
            for alert in alert_list:
                cursor = connection.execute(
                    """
                    INSERT INTO security_alerts (
                        alert_id, timestamp, source_ip, username,
                        detection_rule_id, detection_rule_name,
                        related_event_count, severity, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(alert_id) DO NOTHING
                    """,
                    (
                        alert.alert_id,
                        alert.timestamp.isoformat(timespec="microseconds"),
                        alert.source_ip,
                        alert.username,
                        alert.detection_rule_id,
                        alert.detection_rule_name,
                        alert.related_event_count,
                        alert.severity,
                        alert.status,
                    ),
                )
                if cursor.rowcount:
                    inserted += 1
                connection.executemany(
                    """
                    INSERT INTO alert_evidence (alert_id, event_id)
                    VALUES (?, ?)
                    ON CONFLICT(alert_id, event_id) DO NOTHING
                    """,
                    ((alert.alert_id, event_id) for event_id in alert.supporting_event_ids),
                )
                evidence_count = connection.execute(
                    "SELECT COUNT(*) FROM alert_evidence WHERE alert_id = ?",
                    (alert.alert_id,),
                ).fetchone()[0]
                if evidence_count != alert.related_event_count:
                    raise ValueError(
                        f"Evidence count mismatch for alert {alert.alert_id}: "
                        f"expected {alert.related_event_count}, stored {evidence_count}"
                    )
        return inserted
    finally:
        connection.close()


def load_alerts(database_path: Path = DEFAULT_DATABASE_PATH) -> list[SecurityAlert]:
    """Load persisted alerts and their evidence in deterministic order."""
    connection = _connect(database_path)
    try:
        rows = connection.execute(
            """
            SELECT a.alert_id, a.timestamp, a.source_ip, a.username,
                   a.detection_rule_id, a.detection_rule_name,
                   a.related_event_count, a.severity, a.status,
                   e.event_id
            FROM security_alerts AS a
            JOIN alert_evidence AS e ON e.alert_id = a.alert_id
            ORDER BY a.timestamp, a.alert_id, e.event_id
            """
        ).fetchall()
    finally:
        connection.close()

    grouped: dict[str, list[object]] = {}
    for row in rows:
        alert_id = row[0]
        if alert_id not in grouped:
            grouped[alert_id] = [*row[:9], []]
        grouped[alert_id][9].append(row[9])  # type: ignore[union-attr]

    return [
        SecurityAlert(
            alert_id=row[0],
            timestamp=datetime.fromisoformat(row[1]),
            source_ip=row[2],
            username=row[3],
            detection_rule_id=row[4],
            detection_rule_name=row[5],
            related_event_count=row[6],
            severity=row[7],
            status=row[8],
            supporting_event_ids=tuple(row[9]),
        )
        for row in grouped.values()
    ]


def export_alerts_to_csv(
    alerts: Iterable[SecurityAlert], output_path: Path = DEFAULT_CSV_PATH
) -> Path:
    """Write all alert fields and evidence IDs to a UTF-8 CSV file."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for alert in alerts:
            writer.writerow(
                {
                    "alert_id": alert.alert_id,
                    "timestamp": alert.timestamp.isoformat(timespec="microseconds"),
                    "source_ip": alert.source_ip,
                    "username": alert.username,
                    "detection_rule_id": alert.detection_rule_id,
                    "detection_rule_name": alert.detection_rule_name,
                    "related_event_count": alert.related_event_count,
                    "severity": alert.severity,
                    "status": alert.status,
                    "supporting_event_ids": ";".join(
                        str(event_id) for event_id in alert.supporting_event_ids
                    ),
                }
            )
    return output_path.resolve()
