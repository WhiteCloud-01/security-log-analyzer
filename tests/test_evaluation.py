"""Tests for evaluation.py."""
import sys
import unittest
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from evaluation import evaluate, safe_div     # noqa: E402
from log_parser import Event, parse_log_file  # noqa: E402
from rules import run_all_rules               # noqa: E402


class EvaluationTests(unittest.TestCase):
    def test_zero_denominator_is_undefined_not_zero(self):
        self.assertIsNone(safe_div(0, 0))

    def test_no_alerts_gives_all_false_negatives(self):
        e = Event(2, datetime(2026, 12, 1), "auth", "login_failed", "ali", "10.0.0.1", "m",
                  "suspicious", "x")
        m = evaluate([e], [])
        self.assertEqual((m["TP"], m["FN"], m["FP"], m["TN"]), (0, 1, 0, 0))
        self.assertIsNone(m["precision"])        # TP + FP = 0 -> undefined

    def test_sample_dataset_metrics(self):
        events = parse_log_file(ROOT / "data" / "sample_logs.csv").events
        m = evaluate(events, run_all_rules(events))
        self.assertEqual((m["TP"], m["FP"], m["TN"], m["FN"]), (55, 7, 79, 5))
        self.assertAlmostEqual(m["precision"], 55 / 62)
        self.assertAlmostEqual(m["recall"], 55 / 60)
        self.assertAlmostEqual(m["false_positive_rate"], 7 / 86)


if __name__ == "__main__":
    unittest.main()
