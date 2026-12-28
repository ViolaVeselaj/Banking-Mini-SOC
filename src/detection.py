"""Rule-based detections for standardized banking authentication events."""

from __future__ import annotations

import sqlite3
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATABASE_PATH = PROJECT_ROOT / "database" / "banking_soc.db"

# Detection thresholds and inclusive sliding-window durations.
R1_MIN_FAILED_ATTEMPTS = 5
R1_WINDOW = timedelta(minutes=5)
R2_MIN_DISTINCT_ACCOUNTS = 3
R2_WINDOW = timedelta(minutes=5)
R3_MIN_FAILED_ATTEMPTS = 5
R3_WINDOW = timedelta(minutes=10)

R1_RULE_ID = "R1"
R1_RULE_NAME = "Repeated Failed Login Attempts"
R2_RULE_ID = "R2"
R2_RULE_NAME = "Multiple Account Attempts"
R3_RULE_ID = "R3"
R3_RULE_NAME = "Successful Login After Multiple Failures"


@dataclass(frozen=True)
class AuthenticationEvent:
    """One normalized row from ``authentication_events``."""

    event_id: int
    timestamp: datetime
    source_ip: str
    username: str
    event_type: str


@dataclass(frozen=True)
class Detection:
    """A rule match and the event IDs that provide its supporting evidence."""

    timestamp: datetime
    source_ip: str
    username: str
    rule_id: str
    rule_name: str
    severity: str
    related_event_count: int
    evidence_event_ids: tuple[int, ...]


def _parse_event_timestamp(value: str) -> datetime:
    """Parse the ISO-formatted timestamp stored in the SQLite database."""
    return datetime.fromisoformat(value)


def load_events(database_path: Path = DEFAULT_DATABASE_PATH) -> list[AuthenticationEvent]:
    """Load events chronologically from SQLite without permitting writes."""
    database_path = Path(database_path).resolve()
    if not database_path.is_file():
        raise FileNotFoundError(f"Authentication database not found: {database_path}")

    connection = sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
    try:
        connection.execute("PRAGMA query_only = ON")
        rows = connection.execute(
            """
            SELECT event_id, timestamp, source_ip, username, event_type
            FROM authentication_events
            ORDER BY timestamp, event_id
            """
        )
        return [
            AuthenticationEvent(
                event_id=event_id,
                timestamp=_parse_event_timestamp(timestamp),
                source_ip=source_ip,
                username=username,
                event_type=event_type,
            )
            for event_id, timestamp, source_ip, username, event_type in rows
        ]
    finally:
        connection.close()


def detect_events(events: Iterable[AuthenticationEvent]) -> list[Detection]:
    """Evaluate R1, R2, and R3 over events sorted by timestamp and event ID.

    R1 and R2 emit only when the matching condition transitions from below its
    threshold to satisfied. Their state clears as soon as expired evidence
    makes the condition false, allowing a later threshold crossing to alert.
    R3 is evaluated independently for each successful login.
    """
    chronological_events = sorted(events, key=lambda event: (event.timestamp, event.event_id))

    ip_five_minute_failures: dict[str, deque[AuthenticationEvent]] = defaultdict(deque)
    ip_multi_account_failures: dict[str, deque[AuthenticationEvent]] = defaultdict(deque)
    ip_ten_minute_failures: dict[str, deque[AuthenticationEvent]] = defaultdict(deque)
    user_ten_minute_failures: dict[str, deque[AuthenticationEvent]] = defaultdict(deque)
    r1_active: set[str] = set()
    r2_active: set[str] = set()
    detections: list[Detection] = []

    def expire(queue: deque[AuthenticationEvent], now: datetime, window: timedelta) -> None:
        while queue and now - queue[0].timestamp > window:
            queue.popleft()

    for event in chronological_events:
        ip_failures_5m = ip_five_minute_failures[event.source_ip]
        ip_account_failures_5m = ip_multi_account_failures[event.source_ip]
        ip_failures_10m = ip_ten_minute_failures[event.source_ip]
        user_failures_10m = user_ten_minute_failures[event.username]

        expire(ip_failures_5m, event.timestamp, R1_WINDOW)
        expire(ip_account_failures_5m, event.timestamp, R2_WINDOW)
        expire(ip_failures_10m, event.timestamp, R3_WINDOW)
        expire(user_failures_10m, event.timestamp, R3_WINDOW)

        if len(ip_failures_5m) < R1_MIN_FAILED_ATTEMPTS:
            r1_active.discard(event.source_ip)
        if len({failure.username for failure in ip_account_failures_5m}) < R2_MIN_DISTINCT_ACCOUNTS:
            r2_active.discard(event.source_ip)

        event_type = event.event_type.upper()
        if event_type == "FAILED_LOGIN":
            ip_failures_5m.append(event)
            ip_account_failures_5m.append(event)
            ip_failures_10m.append(event)
            user_failures_10m.append(event)

            if len(ip_failures_5m) >= R1_MIN_FAILED_ATTEMPTS and event.source_ip not in r1_active:
                evidence = tuple(failure.event_id for failure in ip_failures_5m)
                detections.append(
                    Detection(
                        timestamp=event.timestamp,
                        source_ip=event.source_ip,
                        username=event.username,
                        rule_id=R1_RULE_ID,
                        rule_name=R1_RULE_NAME,
                        severity="MEDIUM",
                        related_event_count=len(evidence),
                        evidence_event_ids=evidence,
                    )
                )
                r1_active.add(event.source_ip)

            distinct_accounts = {failure.username for failure in ip_account_failures_5m}
            if (
                len(distinct_accounts) >= R2_MIN_DISTINCT_ACCOUNTS
                and event.source_ip not in r2_active
            ):
                evidence = tuple(failure.event_id for failure in ip_account_failures_5m)
                detections.append(
                    Detection(
                        timestamp=event.timestamp,
                        source_ip=event.source_ip,
                        username=event.username,
                        rule_id=R2_RULE_ID,
                        rule_name=R2_RULE_NAME,
                        severity="LOW",
                        related_event_count=len(evidence),
                        evidence_event_ids=evidence,
                    )
                )
                r2_active.add(event.source_ip)

        elif event_type == "SUCCESS_LOGIN":
            ip_qualifies = len(ip_failures_10m) >= R3_MIN_FAILED_ATTEMPTS
            user_qualifies = len(user_failures_10m) >= R3_MIN_FAILED_ATTEMPTS
            if ip_qualifies or user_qualifies:
                supporting_failures: dict[int, AuthenticationEvent] = {}
                if ip_qualifies:
                    supporting_failures.update(
                        (failure.event_id, failure) for failure in ip_failures_10m
                    )
                if user_qualifies:
                    supporting_failures.update(
                        (failure.event_id, failure) for failure in user_failures_10m
                    )
                ordered_evidence = sorted(
                    supporting_failures.values(),
                    key=lambda failure: (failure.timestamp, failure.event_id),
                )
                evidence_ids = tuple(failure.event_id for failure in ordered_evidence) + (
                    event.event_id,
                )
                detections.append(
                    Detection(
                        timestamp=event.timestamp,
                        source_ip=event.source_ip,
                        username=event.username,
                        rule_id=R3_RULE_ID,
                        rule_name=R3_RULE_NAME,
                        severity="HIGH",
                        related_event_count=len(evidence_ids),
                        evidence_event_ids=evidence_ids,
                    )
                )

    return detections


def run_detection(database_path: Path = DEFAULT_DATABASE_PATH) -> list[Detection]:
    """Read the configured SQLite database and return all detections."""
    return detect_events(load_events(database_path))


def main() -> None:
    """Run the engine against the existing project database and print a summary."""
    events = load_events()
    detections = detect_events(events)
    print(f"Authentication events processed: {len(events):,}")
    for rule_id in (R1_RULE_ID, R2_RULE_ID, R3_RULE_ID):
        matches = [detection for detection in detections if detection.rule_id == rule_id]
        unique_ips = len({detection.source_ip for detection in matches})
        print(
            f"{rule_id} - {matches[0].rule_name if matches else 'No detections'}: "
            f"{len(matches):,} detections, {unique_ips:,} unique source IPs"
        )


if __name__ == "__main__":
    main()
