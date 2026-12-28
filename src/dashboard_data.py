"""Read-only data access helpers for the Streamlit analyst workspace."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATABASE_PATH = PROJECT_ROOT / "database" / "banking_soc.db"
TRIAGE_PATH = PROJECT_ROOT / "results" / "triage.csv"
INCIDENT_REPORT_PATH = PROJECT_ROOT / "reports" / "incident_analysis.md"


def _read_connection(database_path: Path = DEFAULT_DATABASE_PATH) -> sqlite3.Connection:
    """Create a read-only SQLite connection for dashboard queries."""
    path = Path(database_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {path}")
    connection = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")
    return connection


def _query_frame(
    query: str,
    parameters: tuple[Any, ...] = (),
    database_path: Path = DEFAULT_DATABASE_PATH,
) -> pd.DataFrame:
    connection = _read_connection(database_path)
    try:
        return pd.read_sql_query(query, connection, params=parameters)
    finally:
        connection.close()


def load_overview(database_path: Path = DEFAULT_DATABASE_PATH) -> dict[str, Any]:
    """Return source-of-truth KPIs and the rule/severity summary."""
    connection = _read_connection(database_path)
    try:
        events = connection.execute(
            """
            SELECT COUNT(*) AS total_events,
                   SUM(CASE WHEN event_type = 'SUCCESS_LOGIN' THEN 1 ELSE 0 END) AS successful,
                   SUM(CASE WHEN event_type = 'FAILED_LOGIN' THEN 1 ELSE 0 END) AS failed
            FROM authentication_events
            """
        ).fetchone()
        alerts = connection.execute(
            """
            SELECT COUNT(*) AS total_alerts,
                   COUNT(DISTINCT source_ip) AS unique_flagged_ips,
                   SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) AS high_severity
            FROM security_alerts
            """
        ).fetchone()
        rule_summary = pd.read_sql_query(
            """
            SELECT detection_rule_id AS rule_id,
                   detection_rule_name AS rule_name,
                   severity,
                   COUNT(*) AS alert_count
            FROM security_alerts
            GROUP BY detection_rule_id, detection_rule_name, severity
            ORDER BY detection_rule_id
            """,
            connection,
        )
        return {
            "total_events": int(events["total_events"] or 0),
            "successful": int(events["successful"] or 0),
            "failed": int(events["failed"] or 0),
            "total_alerts": int(alerts["total_alerts"] or 0),
            "unique_flagged_ips": int(alerts["unique_flagged_ips"] or 0),
            "high_severity": int(alerts["high_severity"] or 0),
            "rule_summary": rule_summary,
        }
    finally:
        connection.close()


def load_authentication_events(database_path: Path = DEFAULT_DATABASE_PATH) -> pd.DataFrame:
    """Load the existing authentication log fields, ordered chronologically."""
    return _query_frame(
        """
        SELECT event_id, timestamp, source_ip, username, event_type, country, device_type
        FROM authentication_events
        ORDER BY timestamp, event_id
        """,
        database_path=database_path,
    )


def load_alerts(database_path: Path = DEFAULT_DATABASE_PATH) -> pd.DataFrame:
    """Load every persisted alert without altering alert status or evidence."""
    return _query_frame(
        """
        SELECT alert_id, timestamp, source_ip, username,
               detection_rule_id, detection_rule_name,
               related_event_count, severity, status
        FROM security_alerts
        ORDER BY timestamp DESC, alert_id
        """,
        database_path=database_path,
    )


def load_alert_evidence(database_path: Path = DEFAULT_DATABASE_PATH) -> pd.DataFrame:
    """Load linked evidence details for alerts, including supplied labels."""
    return _query_frame(
        """
        SELECT ae.alert_id, e.event_id, e.timestamp, e.source_ip,
               e.username, e.event_type, e.country, e.device_type,
               e.is_attack_ip, e.is_account_takeover
        FROM alert_evidence AS ae
        JOIN authentication_events AS e ON e.event_id = ae.event_id
        ORDER BY ae.alert_id, e.timestamp, e.event_id
        """,
        database_path=database_path,
    )


def load_triage_results(path: Path = TRIAGE_PATH) -> pd.DataFrame:
    """Load the five reviewed triage records from their project CSV."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Triage results not found: {path}")
    return pd.read_csv(path, dtype=str, keep_default_na=False)


def load_incident_report(path: Path = INCIDENT_REPORT_PATH) -> str:
    """Load the existing incident analysis report as UTF-8 text."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Incident report not found: {path}")
    return path.read_text(encoding="utf-8")
