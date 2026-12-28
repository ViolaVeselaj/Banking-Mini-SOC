"""Unit tests for the isolated rule-based detection engine."""

import unittest
from datetime import datetime, timedelta

from src.detection import AuthenticationEvent, detect_events

BASE_TIME = datetime(2020, 1, 1, 12, 0, 0)


def make_event(
    event_id: int,
    seconds: int,
    *,
    source_ip: str = "192.0.2.1",
    username: str = "account-a",
    event_type: str = "FAILED_LOGIN",
) -> AuthenticationEvent:
    return AuthenticationEvent(
        event_id=event_id,
        timestamp=BASE_TIME + timedelta(seconds=seconds),
        source_ip=source_ip,
        username=username,
        event_type=event_type,
    )


class DetectionEngineTests(unittest.TestCase):
    def by_rule(self, events: list[AuthenticationEvent], rule_id: str):
        return [detection for detection in detect_events(events) if detection.rule_id == rule_id]

    def test_r1_independently_detects_five_failed_attempts(self):
        events = [make_event(index, index * 30) for index in range(1, 6)]
        [detection] = self.by_rule(events, "R1")
        self.assertEqual(detection.severity, "MEDIUM")
        self.assertEqual(detection.username, "account-a")
        self.assertEqual(detection.related_event_count, 5)
        self.assertEqual(detection.evidence_event_ids, (1, 2, 3, 4, 5))
        self.assertEqual(self.by_rule(events, "R2"), [])

    def test_r2_independently_detects_three_accounts(self):
        events = [
            make_event(1, 0, username="account-a"),
            make_event(2, 30, username="account-b"),
            make_event(3, 60, username="account-c"),
        ]
        [detection] = self.by_rule(events, "R2")
        self.assertEqual(detection.severity, "LOW")
        self.assertEqual(detection.related_event_count, 3)
        self.assertEqual(detection.evidence_event_ids, (1, 2, 3))
        self.assertEqual(self.by_rule(events, "R1"), [])

    def test_r2_five_minute_window_includes_boundary_but_excludes_outside_event(self):
        at_boundary = [
            make_event(1, 0, username="account-a"),
            make_event(2, 120, username="account-b"),
            make_event(3, 300, username="account-c"),
        ]
        [detection] = self.by_rule(at_boundary, "R2")
        self.assertEqual(detection.evidence_event_ids, (1, 2, 3))

        outside = [
            make_event(1, 0, username="account-a"),
            make_event(2, 120, username="account-b"),
            make_event(3, 301, username="account-c"),
        ]
        self.assertEqual(self.by_rule(outside, "R2"), [])

    def test_r3_independently_correlates_same_ip(self):
        failures = [make_event(i, i * 30, username=f"account-{i}") for i in range(1, 6)]
        success = make_event(
            6, 180, source_ip="192.0.2.1", username="another-account", event_type="SUCCESS_LOGIN"
        )
        [detection] = self.by_rule(failures + [success], "R3")
        self.assertEqual(detection.severity, "HIGH")
        self.assertEqual(detection.evidence_event_ids, (1, 2, 3, 4, 5, 6))
        self.assertEqual(detection.related_event_count, 6)

    def test_r3_independently_correlates_same_account_across_ips(self):
        failures = [
            make_event(i, i * 30, source_ip=f"192.0.2.{i}", username="shared-account")
            for i in range(1, 6)
        ]
        success = make_event(
            6, 180, source_ip="198.51.100.7", username="shared-account", event_type="SUCCESS_LOGIN"
        )
        [detection] = self.by_rule(failures + [success], "R3")
        self.assertEqual(detection.evidence_event_ids, (1, 2, 3, 4, 5, 6))

    def test_normal_activity_does_not_trigger_rules(self):
        events = [
            make_event(1, 0, event_type="SUCCESS_LOGIN"),
            make_event(2, 60, username="account-b"),
            make_event(3, 120, source_ip="198.51.100.2", event_type="SUCCESS_LOGIN"),
            make_event(4, 180, username="account-c"),
        ]
        self.assertEqual(detect_events(events), [])

    def test_thresholds_require_five_failures_and_three_accounts(self):
        four_failures = [make_event(i, i) for i in range(1, 5)]
        two_accounts = [
            make_event(1, 0, username="account-a"),
            make_event(2, 1, username="account-b"),
        ]
        self.assertEqual(self.by_rule(four_failures, "R1"), [])
        self.assertEqual(self.by_rule(two_accounts, "R2"), [])

    def test_five_minute_window_includes_exact_boundary(self):
        events = [
            make_event(1, 0),
            make_event(2, 60),
            make_event(3, 120),
            make_event(4, 180),
            make_event(5, 300),
        ]
        [detection] = self.by_rule(events, "R1")
        self.assertEqual(detection.evidence_event_ids, (1, 2, 3, 4, 5))

    def test_events_just_outside_five_minute_window_do_not_trigger(self):
        events = [
            make_event(1, 0),
            make_event(2, 60),
            make_event(3, 120),
            make_event(4, 180),
            make_event(5, 301),
        ]
        self.assertEqual(self.by_rule(events, "R1"), [])

    def test_r3_ten_minute_window_includes_exact_boundary(self):
        failures = [make_event(i, (i - 1) * 120) for i in range(1, 6)]
        success = make_event(6, 600, event_type="SUCCESS_LOGIN")
        [detection] = self.by_rule(failures + [success], "R3")
        self.assertEqual(detection.evidence_event_ids, (1, 2, 3, 4, 5, 6))

    def test_r3_requires_five_failures(self):
        failures = [make_event(i, i * 30) for i in range(1, 5)]
        success = make_event(5, 150, event_type="SUCCESS_LOGIN")
        self.assertEqual(self.by_rule(failures + [success], "R3"), [])

    def test_r3_events_outside_ten_minute_window_do_not_trigger(self):
        failures = [make_event(i, (i - 1) * 120) for i in range(1, 6)]
        success = make_event(6, 601, event_type="SUCCESS_LOGIN")
        self.assertEqual(self.by_rule(failures + [success], "R3"), [])

    def test_multiple_source_ips_are_tracked_independently(self):
        events = [
            make_event(i, i, source_ip="192.0.2.1") for i in range(1, 5)
        ] + [make_event(i, i, source_ip="198.51.100.2") for i in range(5, 9)]
        self.assertEqual(self.by_rule(events, "R1"), [])
        events.append(make_event(9, 9, source_ip="198.51.100.2"))
        [detection] = self.by_rule(events, "R1")
        self.assertEqual(detection.source_ip, "198.51.100.2")
        self.assertEqual(detection.evidence_event_ids, (5, 6, 7, 8, 9))

    def test_r1_and_r2_suppress_repeated_alerts_until_activity_subsides(self):
        events = [
            make_event(i, i, username=f"account-{i}") for i in range(1, 7)
        ]
        events.append(make_event(7, 305, event_type="SUCCESS_LOGIN"))
        events.extend(make_event(i, 305 + i, username=f"later-{i}") for i in range(8, 13))
        r1 = self.by_rule(events, "R1")
        r2 = self.by_rule(events, "R2")
        self.assertEqual(len(r1), 2)
        self.assertEqual(len(r2), 2)
        self.assertEqual(r1[0].evidence_event_ids, (1, 2, 3, 4, 5))
        self.assertEqual(r1[1].evidence_event_ids, (8, 9, 10, 11, 12))

    def test_r3_emits_at_most_one_detection_per_success_and_deduplicates_evidence(self):
        failures = [make_event(i, i, username="same-account") for i in range(1, 6)]
        first_success = make_event(6, 10, username="same-account", event_type="SUCCESS_LOGIN")
        second_success = make_event(7, 11, username="same-account", event_type="SUCCESS_LOGIN")
        r3 = self.by_rule(failures + [first_success, second_success], "R3")
        self.assertEqual(len(r3), 2)
        self.assertEqual(r3[0].evidence_event_ids, (1, 2, 3, 4, 5, 6))
        self.assertEqual(r3[1].evidence_event_ids, (1, 2, 3, 4, 5, 7))
        for detection in r3:
            self.assertEqual(len(detection.evidence_event_ids), len(set(detection.evidence_event_ids)))

    def test_events_are_processed_chronologically(self):
        events = [
            make_event(5, 4),
            make_event(3, 2),
            make_event(1, 0),
            make_event(4, 3),
            make_event(2, 1),
        ]
        [detection] = self.by_rule(events, "R1")
        self.assertEqual(detection.timestamp, BASE_TIME + timedelta(seconds=4))
        self.assertEqual(detection.evidence_event_ids, (1, 2, 3, 4, 5))


if __name__ == "__main__":
    unittest.main()
