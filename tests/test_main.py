"""End-to-end tests for main.py (parser -> rules -> storage -> summary)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from main import main   # noqa: E402

DATA = str(ROOT / "data" / "sample_logs.csv")


class MainTests(unittest.TestCase):
    def test_full_run_creates_output_files(self):
        with tempfile.TemporaryDirectory() as out:
            code = main(["--input", DATA, "--output", out, "--quiet"])
            self.assertEqual(code, 0)
            for name in ("alerts.csv", "alerts.json", "rejected_rows.csv", "summary.json"):
                self.assertTrue((Path(out) / name).is_file(), name)

    def test_summary_counts_are_consistent(self):
        with tempfile.TemporaryDirectory() as out:
            main(["--input", DATA, "--output", out, "--quiet"])
            s = json.loads((Path(out) / "summary.json").read_text())
            alerts = json.loads((Path(out) / "alerts.json").read_text())
            self.assertEqual(s["rows_read"], s["events_accepted"] + s["rows_rejected"])
            self.assertEqual(s["alerts_total"], len(alerts))
            self.assertEqual(sum(s["alerts_by_rule"].values()), s["alerts_total"])
            self.assertEqual(sum(s["alerts_by_severity"].values()), s["alerts_total"])

    def test_missing_file_returns_error_code(self):
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(main(["--input", "missing.csv", "--output", out, "--quiet"]), 2)

    def test_format_json_only(self):
        with tempfile.TemporaryDirectory() as out:
            main(["--input", DATA, "--output", out, "--format", "json", "--quiet"])
            self.assertTrue((Path(out) / "alerts.json").is_file())
            self.assertFalse((Path(out) / "alerts.csv").exists())


if __name__ == "__main__":
    unittest.main()
