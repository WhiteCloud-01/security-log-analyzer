"""Tests for the detection rules (positive, negative and boundary cases).
Run from the project folder:
    python -m unittest discover tests -v
"""
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from log_parser import Event, parse_log_file                       # noqa: E402
from rules import (rule_r1_repeated_failed_logins, rule_r2_success_after_failures,   # noqa: E402
                   rule_r3_privileged_change, rule_r4_unusual_volume,
                   rule_r5_repeated_access_denied, run_all_rules)

BASE = datetime(2026, 12, 1, 10, 0, 0)


def ev(seconds, event_type, user="ali", ip="10.0.0.1", line=1):
    return Event(line, BASE + timedelta(seconds=seconds), "auth", event_type,
                 user, ip, "msg")


def failures(n, gap, user="ali"):
    return [ev(i * gap, "login_failed", user, line=i + 1) for i in range(n)]


class R1Tests(unittest.TestCase):
    def test_positive_six_failures(self):
        self.assertEqual(len(rule_r1_repeated_failed_logins(failures(6, 10))), 1)

    def test_boundary_below_threshold(self):          # 4 failures -> no alert
        self.assertEqual(rule_r1_repeated_failed_logins(failures(4, 10)), [])

    def test_boundary_at_threshold(self):             # exactly 5 -> alert
        self.assertEqual(len(rule_r1_repeated_failed_logins(failures(5, 10))), 1)

    def test_negative_spread_out(self):               # 5 failures but 10 min apart
        self.assertEqual(rule_r1_repeated_failed_logins(failures(5, 600)), [])

    def test_boundary_window_edge(self):              # first and last exactly 300 s apart
        self.assertEqual(len(rule_r1_repeated_failed_logins(failures(5, 75))), 1)

    def test_different_users_not_mixed(self):         # 3 + 3 failures, different users
        events = failures(3, 10, "ali") + failures(3, 10, "sara")
        self.assertEqual(rule_r1_repeated_failed_logins(events), [])

    def test_alert_has_evidence(self):
        alert = rule_r1_repeated_failed_logins(failures(5, 10))[0]
        self.assertEqual(alert.rule_id, "R1")
        self.assertEqual(len(alert.evidence), 5)
        self.assertEqual(alert.severity, "Medium")

    def test_high_severity_at_ten(self):
        alert = rule_r1_repeated_failed_logins(failures(10, 10))[0]
        self.assertEqual(alert.severity, "High")


class R2Tests(unittest.TestCase):
    def test_positive(self):
        events = failures(3, 10) + [ev(60, "login_success", line=99)]
        self.assertEqual(len(rule_r2_success_after_failures(events)), 1)

    def test_negative_two_failures(self):
        events = failures(2, 10) + [ev(60, "login_success", line=99)]
        self.assertEqual(rule_r2_success_after_failures(events), [])

    def test_negative_failures_too_old(self):
        events = failures(3, 10) + [ev(1000, "login_success", line=99)]
        self.assertEqual(rule_r2_success_after_failures(events), [])

    def test_negative_different_user(self):
        events = failures(3, 10, "sara") + [ev(60, "login_success", "ali", line=99)]
        self.assertEqual(rule_r2_success_after_failures(events), [])


class R3Tests(unittest.TestCase):
    def test_positive(self):
        self.assertEqual(len(rule_r3_privileged_change([ev(0, "privilege_change")])), 1)

    def test_negative(self):
        self.assertEqual(rule_r3_privileged_change([ev(0, "login_success")]), [])


class R4Tests(unittest.TestCase):
    def test_positive(self):
        events = [ev(i, "file_access", line=i) for i in range(20)]
        self.assertEqual(len(rule_r4_unusual_volume(events)), 1)

    def test_boundary_below(self):
        events = [ev(i, "file_access", line=i) for i in range(19)]
        self.assertEqual(rule_r4_unusual_volume(events), [])

    def test_negative_spread_out(self):
        events = [ev(i * 10, "file_access", line=i) for i in range(20)]
        self.assertEqual(rule_r4_unusual_volume(events), [])


class R5Tests(unittest.TestCase):
    def test_positive(self):
        events = [ev(i * 20, "access_denied", line=i) for i in range(5)]
        alert = rule_r5_repeated_access_denied(events)[0]
        self.assertEqual(alert.severity, "Low")

    def test_boundary_below(self):
        events = [ev(i * 20, "access_denied", line=i) for i in range(4)]
        self.assertEqual(rule_r5_repeated_access_denied(events), [])


class IntegrationTests(unittest.TestCase):
    def test_sample_dataset_alerts(self):
        """The real dataset must produce exactly the alerts the data dictionary expects."""
        alerts = run_all_rules(parse_log_file(ROOT / "data" / "sample_logs.csv").events)
        by_rule = {}
        for a in alerts:
            by_rule[a.rule_id] = by_rule.get(a.rule_id, 0) + 1
        self.assertEqual(by_rule, {"R1": 4, "R2": 2, "R3": 4, "R4": 1, "R5": 1})
        # no alert may come from a normal or below-threshold scenario
        for a in alerts:
            for s in a.scenarios:
                self.assertFalse(s.startswith(("normal", "B1", "B2", "B3")), s)

    def test_alert_ids_unique(self):
        alerts = run_all_rules(parse_log_file(ROOT / "data" / "sample_logs.csv").events)
        ids = [a.alert_id for a in alerts]
        self.assertEqual(len(ids), len(set(ids)))

    def test_repeatability(self):
        events = parse_log_file(ROOT / "data" / "sample_logs.csv").events
        first = [(a.rule_id, a.timestamp, a.entity) for a in run_all_rules(events)]
        second = [(a.rule_id, a.timestamp, a.entity) for a in run_all_rules(events)]
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
