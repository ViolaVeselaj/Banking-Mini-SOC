"""Alert generator and SQLite persistence tests using temporary databases."""

import csv
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime
from pathlib import Path

from src.alerts import (
    CSV_FIELDS,
    SecurityAlert,
    export_alerts_to_csv,
    generate_alerts,
    load_alerts,
    persist_alerts,
)
from src.detection import Detection


class AlertLayerTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.database_path = self.root / "test_soc.db"
        connection = sqlite3.connect(self.database_path)
        try:
            connection.execute(
                """
                CREATE TABLE authentication_events (
                    event_id INTEGER PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    username TEXT NOT NULL,
                    event_type TEXT NOT NULL
                )
                """
            )
            connection.executemany(
                "INSERT INTO authentication_events VALUES (?, ?, ?, ?, ?)",
                [
                    (event_id, f"2020-01-01 12:00:0{event_id}.000", "192.0.2.1", f"user-{event_id}", "FAILED_LOGIN")
                    for event_id in range(1, 7)
                ],
            )
            connection.commit()
        finally:
            connection.close()

    def tearDown(self):
        self.temp_dir.cleanup()

    @staticmethod
    def detection(
        *, rule_id="R1", severity="MEDIUM", event_id=5, evidence=(1, 2, 3, 4, 5)
    ):
        return Detection(
            timestamp=datetime(2020, 1, 1, 12, 0, 5),
            source_ip="192.0.2.1",
            username="user-5",
            rule_id=rule_id,
            rule_name=f"Rule {rule_id}",
            severity=severity,
            related_event_count=len(evidence),
            evidence_event_ids=evidence,
        )

    def test_alert_has_required_fields_and_open_default(self):
        [alert] = generate_alerts([self.detection()])
        self.assertTrue(alert.alert_id.startswith("ALT-"))
        self.assertEqual(alert.timestamp, datetime(2020, 1, 1, 12, 0, 5))
        self.assertEqual(alert.source_ip, "192.0.2.1")
        self.assertEqual(alert.username, "user-5")
        self.assertEqual(alert.detection_rule_id, "R1")
        self.assertEqual(alert.detection_rule_name, "Rule R1")
        self.assertEqual(alert.related_event_count, 5)
        self.assertEqual(alert.severity, "MEDIUM")
        self.assertEqual(alert.status, "OPEN")
        self.assertEqual(alert.supporting_event_ids, (1, 2, 3, 4, 5))

    def test_alert_id_is_unique_for_distinct_detections_and_reproducible(self):
        first = self.detection()
        other = self.detection(rule_id="R2", severity="LOW", evidence=(2, 3, 4))
        first_run = generate_alerts([first, other])
        second_run = generate_alerts([first, other])
        ids = [alert.alert_id for alert in first_run]
        self.assertEqual(ids, [alert.alert_id for alert in second_run])
        self.assertEqual(len(ids), len(set(ids)))

    def test_severity_is_preserved_for_all_levels(self):
        detections = [
            self.detection(rule_id="R2", severity="LOW", evidence=(1, 2, 3)),
            self.detection(rule_id="R1", severity="MEDIUM"),
            self.detection(rule_id="R3", severity="HIGH", evidence=(1, 2, 3, 4, 5, 6)),
        ]
        self.assertEqual(
            [alert.severity for alert in generate_alerts(detections)],
            ["LOW", "MEDIUM", "HIGH"],
        )

    def test_alert_without_evidence_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "supporting event evidence"):
            generate_alerts([self.detection(evidence=())])

    def test_database_persistence_and_evidence_relationships(self):
        alerts = generate_alerts([self.detection()])
        self.assertEqual(persist_alerts(alerts, self.database_path), 1)
        [stored] = load_alerts(self.database_path)
        self.assertEqual(stored, alerts[0])
        with closing(sqlite3.connect(self.database_path)) as connection:
            self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 0)
            # Foreign keys are enabled per application connection; verify actual integrity.
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
            evidence = connection.execute(
                "SELECT event_id FROM alert_evidence WHERE alert_id = ? ORDER BY event_id",
                (stored.alert_id,),
            ).fetchall()
            self.assertEqual(evidence, [(1,), (2,), (3,), (4,), (5,)])

    def test_foreign_keys_reject_missing_authentication_event(self):
        alert = generate_alerts([self.detection(evidence=(999,))])[0]
        with self.assertRaises(sqlite3.IntegrityError):
            persist_alerts([alert], self.database_path)
        with closing(sqlite3.connect(self.database_path)) as connection:
            count = connection.execute("SELECT COUNT(*) FROM security_alerts").fetchone()[0]
        self.assertEqual(count, 0)

    def test_repeated_persistence_does_not_duplicate_alerts_or_evidence(self):
        alerts = generate_alerts([self.detection()])
        self.assertEqual(persist_alerts(alerts, self.database_path), 1)
        self.assertEqual(persist_alerts(alerts, self.database_path), 0)
        with closing(sqlite3.connect(self.database_path)) as connection:
            alert_count = connection.execute("SELECT COUNT(*) FROM security_alerts").fetchone()[0]
            evidence_count = connection.execute("SELECT COUNT(*) FROM alert_evidence").fetchone()[0]
        self.assertEqual(alert_count, 1)
        self.assertEqual(evidence_count, 5)

    def test_csv_export_has_mandatory_fields_and_all_alerts(self):
        alerts = generate_alerts(
            [
                self.detection(),
                self.detection(rule_id="R2", severity="LOW", evidence=(1, 2, 3)),
            ]
        )
        csv_path = export_alerts_to_csv(alerts, self.root / "exports" / "alerts.csv")
        with csv_path.open(encoding="utf-8", newline="") as csv_file:
            reader = csv.DictReader(csv_file)
            rows = list(reader)
        self.assertEqual(tuple(reader.fieldnames), CSV_FIELDS)
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({row["alert_id"] for row in rows}), 2)
        self.assertEqual(rows[0]["supporting_event_ids"], "1;2;3;4;5")

    def test_original_authentication_events_are_preserved(self):
        with closing(sqlite3.connect(self.database_path)) as connection:
            before = connection.execute(
                "SELECT event_id, timestamp, source_ip, username, event_type "
                "FROM authentication_events ORDER BY event_id"
            ).fetchall()
        persist_alerts(generate_alerts([self.detection()]), self.database_path)
        with closing(sqlite3.connect(self.database_path)) as connection:
            after = connection.execute(
                "SELECT event_id, timestamp, source_ip, username, event_type "
                "FROM authentication_events ORDER BY event_id"
            ).fetchall()
        self.assertEqual(after, before)
        self.assertEqual(len(after), 6)


if __name__ == "__main__":
    unittest.main()
