"""Tests for log_parser.py.  Run from the project folder:
    python -m unittest discover tests -v
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from log_parser import parse_log_file   # noqa: E402

HEADER = "timestamp,source,event_type,username,source_ip,message,label,scenario\n"


def write_temp_csv(body):
    f = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8")
    f.write(HEADER + body)
    f.close()
    return f.name


class ParserTests(unittest.TestCase):

    def test_valid_row_is_accepted(self):
        path = write_temp_csv("2026-12-01 10:00:00,auth,login_failed,ali,192.168.1.10,Wrong password,normal,x\n")
        result = parse_log_file(path)
        self.assertEqual(len(result.events), 1)
        self.assertEqual(result.events[0].username, "ali")
        self.assertEqual(len(result.rejected), 0)

    def test_missing_timestamp_is_rejected(self):
        path = write_temp_csv(",auth,login_failed,ali,192.168.1.10,msg,normal,x\n")
        result = parse_log_file(path)
        self.assertEqual(len(result.events), 0)
        self.assertEqual(result.rejected[0].reason, "missing timestamp")

    def test_invalid_timestamp_is_rejected(self):
        path = write_temp_csv("not-a-time,auth,login_failed,ali,192.168.1.10,msg,normal,x\n")
        self.assertIn("invalid timestamp", parse_log_file(path).rejected[0].reason)

    def test_too_few_columns_is_rejected(self):
        path = write_temp_csv("2026-12-01 10:00:00,auth,login_failed\n")
        self.assertIn("too few columns", parse_log_file(path).rejected[0].reason)

    def test_invalid_ip_is_rejected(self):
        path = write_temp_csv("2026-12-01 10:00:00,auth,login_failed,ali,999.1.1.1,msg,normal,x\n")
        self.assertIn("invalid IP", parse_log_file(path).rejected[0].reason)

    def test_blank_lines_are_counted_not_crashing(self):
        path = write_temp_csv("\n2026-12-01 10:00:00,auth,login_failed,ali,192.168.1.10,msg,normal,x\n\n")
        result = parse_log_file(path)
        self.assertEqual(len(result.events), 1)
        self.assertEqual(result.blank_lines, 2)

    def test_missing_file_raises_clear_error(self):
        with self.assertRaises(FileNotFoundError):
            parse_log_file("no_such_file.csv")

    def test_wrong_file_type_is_refused(self):
        with tempfile.NamedTemporaryFile("w", suffix=".exe", delete=False) as f:
            name = f.name
        with self.assertRaises(ValueError):
            parse_log_file(name)

    def test_sample_dataset_counts(self):
        """Integration test: the real dataset has 134 good rows and 6 bad rows."""
        result = parse_log_file(ROOT / "data" / "sample_logs.csv")
        self.assertEqual(len(result.events), 134)
        self.assertEqual(len(result.rejected), 6)


if __name__ == "__main__":
    unittest.main()
