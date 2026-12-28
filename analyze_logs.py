"""Run detection, create structured alerts, persist them, and export CSV."""

from collections import Counter
from pathlib import Path

from src.alerts import (
    DEFAULT_CSV_PATH,
    DEFAULT_DATABASE_PATH,
    export_alerts_to_csv,
    generate_alerts,
    load_alerts,
    persist_alerts,
)
from src.detection import R1_RULE_ID, R2_RULE_ID, R3_RULE_ID, load_events, detect_events

RULE_ORDER = (R1_RULE_ID, R2_RULE_ID, R3_RULE_ID)


def run_analysis(
    database_path: Path = DEFAULT_DATABASE_PATH,
    csv_path: Path = DEFAULT_CSV_PATH,
) -> dict[str, int]:
    """Execute detection and alert handling; return summary counts."""
    events = load_events(database_path)
    detections = detect_events(events)
    alerts = generate_alerts(detections)
    inserted_alerts = persist_alerts(alerts, database_path)

    # Export the canonical persisted collection so re-runs produce a complete CSV.
    persisted_alerts = load_alerts(database_path)
    export_alerts_to_csv(persisted_alerts, csv_path)

    by_rule = Counter(alert.detection_rule_id for alert in persisted_alerts)
    by_severity = Counter(alert.severity for alert in persisted_alerts)
    summary = {
        "authentication_events": len(events),
        "detections": len(detections),
        "alerts": len(persisted_alerts),
        "new_alerts": inserted_alerts,
        **{f"rule_{rule_id}": by_rule[rule_id] for rule_id in RULE_ORDER},
        **{f"severity_{severity}": by_severity[severity] for severity in ("LOW", "MEDIUM", "HIGH")},
    }

    print(f"Authentication events processed: {summary['authentication_events']:,}")
    print(f"Detections generated: {summary['detections']:,}")
    print(f"Alerts stored: {summary['alerts']:,} ({summary['new_alerts']:,} new this run)")
    print("Alerts by detection rule:")
    for rule_id in RULE_ORDER:
        print(f"  {rule_id}: {by_rule[rule_id]:,}")
    print("Alerts by severity:")
    for severity in ("LOW", "MEDIUM", "HIGH"):
        print(f"  {severity}: {by_severity[severity]:,}")
    print(f"CSV export: {Path(csv_path).resolve()}")
    return summary


def main() -> None:
    run_analysis()


if __name__ == "__main__":
    main()
