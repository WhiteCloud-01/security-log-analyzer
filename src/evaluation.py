"""
evaluation.py
Compares the alerts with the expected labels in the dataset and calculates
precision, recall, F1-score and false-positive rate.

Unit of analysis: ONE LOG EVENT.
  * An event is "flagged" if it appears as evidence in at least one alert.
  * An event is "suspicious" if its `label` column says so.
  TP = suspicious and flagged        FN = suspicious and NOT flagged
  FP = normal and flagged            TN = normal and NOT flagged
Malformed rows are excluded (they are never turned into events).

Usage:
    python src/evaluation.py
    python src/evaluation.py --benchmark       # also measures speed on bigger inputs
"""
import argparse
import csv
import json
import sys
import tempfile
import time
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from log_parser import parse_log_file, TIME_FORMAT   # noqa: E402
from rules import run_all_rules                       # noqa: E402


def safe_div(numerator, denominator):
    """Return None (undefined) instead of silently returning 0."""
    return None if denominator == 0 else numerator / denominator


def fmt(value):
    return "undefined" if value is None else f"{value:.3f}"


def evaluate(events, alerts):
    flagged_lines = {n for a in alerts for n in a.evidence_lines}
    tp = fp = tn = fn = 0
    per_scenario = defaultdict(lambda: {"label": "", "events": 0, "flagged": 0})
    for e in events:
        suspicious = e.label == "suspicious"
        flagged = e.line_no in flagged_lines
        if suspicious and flagged:
            tp += 1
        elif suspicious:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
        row = per_scenario[e.scenario or "(none)"]
        row["label"] = e.label
        row["events"] += 1
        row["flagged"] += int(flagged)

    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    f1 = None if precision is None or recall is None or (precision + recall) == 0 \
        else 2 * precision * recall / (precision + recall)
    return {
        "unit": "event",
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": safe_div(fp, fp + tn),
        "per_scenario": dict(per_scenario),
    }


def print_evaluation(m):
    print("=" * 64)
    print(" EVALUATION (unit of analysis: one log event)")
    print("=" * 64)
    print(f" TP={m['TP']}  FP={m['FP']}  TN={m['TN']}  FN={m['FN']}")
    print(f" Precision           : {fmt(m['precision'])}")
    print(f" Recall              : {fmt(m['recall'])}")
    print(f" F1-score            : {fmt(m['f1'])}")
    print(f" False-positive rate : {fmt(m['false_positive_rate'])}")
    print("-" * 64)
    print(f" {'Scenario':<32}{'Label':<12}{'Events':>7}{'Flagged':>9}")
    for name, row in sorted(m["per_scenario"].items()):
        note = ""
        if row["label"] == "suspicious" and row["flagged"] < row["events"]:
            note = "  <- MISSED (FN)"
        elif row["label"] == "normal" and row["flagged"] > 0:
            note = "  <- FALSE ALARM (FP)"
        print(f" {name:<32}{row['label']:<12}{row['events']:>7}{row['flagged']:>9}{note}")
    print("=" * 64)
    print(" Caution: the dataset is small and written by the author, so these")
    print(" numbers show the rules work as designed, not real-world accuracy.")


def benchmark(source_csv, sizes=(1000, 10000, 50000)):
    """Time parse + detection on bigger files made by repeating the sample data."""
    base = [r for r in list(csv.reader(open(source_csv, encoding="utf-8")))[1:] if len(r) >= 6]
    from datetime import datetime
    print("=" * 64)
    print(" PERFORMANCE (parse + detect, repeated sample data)")
    print("=" * 64)
    print(f" {'Records':>9}{'Alerts':>9}{'Seconds':>10}{'Records/sec':>14}")
    results = []
    for size in sizes:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "big.csv"
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["timestamp", "source", "event_type", "username", "source_ip",
                            "message", "label", "scenario"])
                written, copy = 0, 0
                while written < size:
                    for r in base:
                        if written >= size:
                            break
                        try:
                            t = datetime.strptime(r[0], TIME_FORMAT) + timedelta(days=copy)
                        except ValueError:
                            continue
                        w.writerow([t.strftime(TIME_FORMAT)] + r[1:])
                        written += 1
                    copy += 1
            start = time.perf_counter()
            result = parse_log_file(path)
            alerts = run_all_rules(result.events)
            seconds = time.perf_counter() - start
        results.append({"records": size, "alerts": len(alerts), "seconds": round(seconds, 4)})
        print(f" {size:>9}{len(alerts):>9}{seconds:>10.3f}{size / seconds:>14.0f}")
    print("=" * 64)
    return results


def main(argv=None):
    ap = argparse.ArgumentParser(description="Evaluate the analyzer against labelled data")
    ap.add_argument("--input", default="data/sample_logs.csv")
    ap.add_argument("--output", default="output")
    ap.add_argument("--benchmark", action="store_true", help="also measure processing speed")
    args = ap.parse_args(argv)

    try:
        result = parse_log_file(args.input)
    except (FileNotFoundError, ValueError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 2
    alerts = run_all_rules(result.events)
    metrics = evaluate(result.events, alerts)
    print_evaluation(metrics)

    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    report = {"metrics": metrics}
    if args.benchmark:
        report["benchmark"] = benchmark(args.input)
    with open(out / "evaluation.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f" Saved: {out / 'evaluation.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
