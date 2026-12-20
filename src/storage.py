"""
storage.py
Saves results to disk: alerts (CSV and JSON), rejected rows (CSV) and a
summary (JSON). Output contains only the fields needed; no secrets.
"""
import csv
import json
from pathlib import Path

ALERT_FIELDS = ["alert_id", "timestamp", "rule_id", "rule_name", "severity",
                "entity", "reason", "evidence_lines", "evidence"]


def _alert_to_dict(alert):
    return {
        "alert_id": alert.alert_id,
        "timestamp": alert.timestamp,
        "rule_id": alert.rule_id,
        "rule_name": alert.rule_name,
        "severity": alert.severity,
        "entity": alert.entity,
        "reason": alert.reason,
        "evidence_lines": alert.evidence_lines,
        "evidence": alert.evidence,
    }


def save_alerts_csv(alerts, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=ALERT_FIELDS)
        writer.writeheader()
        for alert in alerts:
            row = _alert_to_dict(alert)
            row["evidence_lines"] = ";".join(str(n) for n in row["evidence_lines"])
            row["evidence"] = " | ".join(row["evidence"])
            writer.writerow(row)


def save_alerts_json(alerts, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump([_alert_to_dict(a) for a in alerts], f, indent=2)


def save_rejected_csv(rejected, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["line_no", "reason", "raw_row"])
        for r in rejected:
            writer.writerow([r.line_no, r.reason, r.raw])


def save_summary_json(summary, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)


def ensure_output_dir(path):
    out = Path(path)
    out.mkdir(parents=True, exist_ok=True)
    return out
