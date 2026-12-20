"""
main.py
Command-line entry point of the Security Log Analyzer.

Usage:
    python src/main.py
    python src/main.py --input data/sample_logs.csv --output output --format both
"""
import argparse
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from log_parser import parse_log_file           # noqa: E402
from rules import run_all_rules                 # noqa: E402
from alerts import SEVERITY_ORDER               # noqa: E402
import storage                                  # noqa: E402


def build_summary(result, alerts, seconds):
    by_rule = Counter(a.rule_id for a in alerts)
    by_severity = Counter(a.severity for a in alerts)
    return {
        "rows_read": result.total_rows,
        "events_accepted": len(result.events),
        "rows_rejected": len(result.rejected),
        "blank_lines": result.blank_lines,
        "alerts_total": len(alerts),
        "alerts_by_rule": dict(sorted(by_rule.items())),
        "alerts_by_severity": {s: by_severity.get(s, 0)
                               for s in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get, reverse=True)},
        "processing_seconds": round(seconds, 4),
    }


def print_report(input_path, result, alerts, summary):
    line = "=" * 64
    print(line)
    print(" SECURITY LOG ANALYZER")
    print(line)
    print(f" Input file        : {input_path}")
    print(f" Rows read         : {summary['rows_read']}")
    print(f" Events accepted   : {summary['events_accepted']}")
    print(f" Rows rejected     : {summary['rows_rejected']}")
    for r in result.rejected:
        print(f"     line {r.line_no}: {r.reason}")
    print(line)
    print(f" ALERTS ({len(alerts)})")
    print(line)
    for a in alerts:
        print(f" [{a.alert_id}] {a.severity.upper():<6} {a.rule_id} - {a.rule_name}")
        print(f"     time   : {a.timestamp}")
        print(f"     entity : {a.entity}")
        print(f"     reason : {a.reason}")
        print(f"     lines  : {', '.join(str(n) for n in a.evidence_lines)}")
    print(line)
    print(" SUMMARY")
    print(line)
    print(f" Alerts by rule     : {summary['alerts_by_rule']}")
    print(f" Alerts by severity : {summary['alerts_by_severity']}")
    print(f" Processing time    : {summary['processing_seconds']} seconds")
    print(line)
    print(" Note: alerts are indicators that need investigation, not proof of an attack.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Security Log Analyzer and Automated Alert System")
    parser.add_argument("--input", default="data/sample_logs.csv", help="CSV log file to analyze")
    parser.add_argument("--output", default="output", help="folder for result files")
    parser.add_argument("--format", choices=["csv", "json", "both"], default="both",
                        help="format for the saved alerts")
    parser.add_argument("--quiet", action="store_true", help="do not print the report")
    args = parser.parse_args(argv)

    start = time.perf_counter()
    try:
        result = parse_log_file(args.input)
    except (FileNotFoundError, ValueError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 2
    alerts = run_all_rules(result.events)
    seconds = time.perf_counter() - start

    summary = build_summary(result, alerts, seconds)
    out = storage.ensure_output_dir(args.output)
    if args.format in ("csv", "both"):
        storage.save_alerts_csv(alerts, out / "alerts.csv")
    if args.format in ("json", "both"):
        storage.save_alerts_json(alerts, out / "alerts.json")
    storage.save_rejected_csv(result.rejected, out / "rejected_rows.csv")
    storage.save_summary_json(summary, out / "summary.json")

    if not args.quiet:
        print_report(args.input, result, alerts, summary)
        print(f" Results saved in  : {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
