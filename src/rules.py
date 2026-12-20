"""
rules.py
Five transparent, rule-based detections. Each rule takes a list of Events
(sorted by time) and returns a list of Alerts. Rules look only at the event
fields (never at label or scenario).

R1  Repeated failed logins          (per username)
R2  Successful login after failures (per username)
R3  Privileged account change       (any account_created / privilege_change)
R4  Unusual activity volume         (per source IP)
R5  Repeated access denied          (per username)
"""
from collections import defaultdict
from datetime import timedelta

from alerts import make_alert
from config import THRESHOLDS, PRIVILEGED_EVENT_TYPES


def _find_bursts(events, count, window_seconds):
    """
    Slide through time-sorted events. Whenever `count` or more events fall
    inside one window, report them as ONE burst, then continue after the
    burst so the same activity is not reported twice.
    """
    window = timedelta(seconds=window_seconds)
    bursts, i = [], 0
    while i < len(events):
        start = events[i].timestamp
        j = i
        while j < len(events) and events[j].timestamp - start <= window:
            j += 1
        in_window = events[i:j]
        if len(in_window) >= count:
            bursts.append(in_window)
            i += len(in_window)
        else:
            i += 1
    return bursts


def _group_by(events, key):
    groups = defaultdict(list)
    for e in events:
        value = key(e)
        if value:                      # skip events where the field is empty
            groups[value].append(e)
    return groups


# ---------- R1 ----------
def rule_r1_repeated_failed_logins(events):
    cfg = THRESHOLDS["R1"]
    failed = [e for e in events if e.event_type == "login_failed"]
    alerts = []
    for user, evs in _group_by(failed, lambda e: e.username).items():
        for burst in _find_bursts(evs, cfg["count"], cfg["window_seconds"]):
            severity = "High" if len(burst) >= cfg["high_at"] else "Medium"
            alerts.append(make_alert(
                "R1", "Repeated failed logins", severity, user,
                f"{len(burst)} failed logins for '{user}' within "
                f"{cfg['window_seconds']} seconds (threshold {cfg['count']}).", burst))
    return alerts


# ---------- R2 ----------
def rule_r2_success_after_failures(events):
    cfg = THRESHOLDS["R2"]
    window = timedelta(seconds=cfg["window_seconds"])
    alerts = []
    failed_by_user = _group_by(
        [e for e in events if e.event_type == "login_failed"], lambda e: e.username)
    for success in (e for e in events if e.event_type == "login_success"):
        if not success.username:
            continue
        before = [f for f in failed_by_user.get(success.username, [])
                  if timedelta(0) <= success.timestamp - f.timestamp <= window]
        if len(before) >= cfg["failures"]:
            alerts.append(make_alert(
                "R2", "Successful login after failures", "High", success.username,
                f"Login succeeded for '{success.username}' after {len(before)} failed "
                f"logins within {cfg['window_seconds']} seconds "
                f"(threshold {cfg['failures']}).", before + [success]))
    return alerts


# ---------- R3 ----------
def rule_r3_privileged_change(events):
    alerts = []
    for e in events:
        if e.event_type in PRIVILEGED_EVENT_TYPES:
            alerts.append(make_alert(
                "R3", "Privileged account change", "High", e.username or e.source_ip,
                f"Event '{e.event_type}' observed for '{e.username}'. "
                f"Verify it was authorized.", [e]))
    return alerts


# ---------- R4 ----------
def rule_r4_unusual_volume(events):
    cfg = THRESHOLDS["R4"]
    alerts = []
    for ip, evs in _group_by(events, lambda e: e.source_ip).items():
        for burst in _find_bursts(evs, cfg["count"], cfg["window_seconds"]):
            alerts.append(make_alert(
                "R4", "Unusual activity volume", "Medium", ip,
                f"{len(burst)} events from IP {ip} within "
                f"{cfg['window_seconds']} seconds (threshold {cfg['count']}).", burst))
    return alerts


# ---------- R5 ----------
def rule_r5_repeated_access_denied(events):
    cfg = THRESHOLDS["R5"]
    denied = [e for e in events if e.event_type == "access_denied"]
    alerts = []
    for user, evs in _group_by(denied, lambda e: e.username).items():
        for burst in _find_bursts(evs, cfg["count"], cfg["window_seconds"]):
            severity = "Medium" if len(burst) >= cfg["medium_at"] else "Low"
            alerts.append(make_alert(
                "R5", "Repeated access denied", severity, user,
                f"{len(burst)} access-denied events for '{user}' within "
                f"{cfg['window_seconds']} seconds (threshold {cfg['count']}).", burst))
    return alerts


ALL_RULES = [
    rule_r1_repeated_failed_logins,
    rule_r2_success_after_failures,
    rule_r3_privileged_change,
    rule_r4_unusual_volume,
    rule_r5_repeated_access_denied,
]


def run_all_rules(events):
    """Run every rule, sort alerts by time, and give each a unique ID."""
    events = sorted(events, key=lambda e: e.timestamp)
    alerts = []
    for rule in ALL_RULES:
        alerts.extend(rule(events))
    alerts.sort(key=lambda a: (a.timestamp, a.rule_id))
    for number, alert in enumerate(alerts, start=1):
        alert.alert_id = f"A-{number:04d}"
    return alerts
