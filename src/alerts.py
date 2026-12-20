"""
alerts.py
Defines what an Alert looks like and builds alerts with supporting evidence.
"""
from dataclasses import dataclass, field

SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3}


@dataclass
class Alert:
    alert_id: str          # filled in later, e.g. A-0001
    timestamp: str         # time the rule condition was met (last evidence event)
    rule_id: str           # R1 ... R5
    rule_name: str
    severity: str          # Low / Medium / High
    entity: str            # affected username or IP
    reason: str            # plain-English explanation
    evidence_lines: list = field(default_factory=list)   # CSV line numbers
    evidence: list = field(default_factory=list)         # readable event summaries
    scenarios: list = field(default_factory=list)        # for evaluation only


def describe_event(event):
    """One readable line describing an event (used as evidence)."""
    return (f"line {event.line_no}: {event.timestamp:%Y-%m-%d %H:%M:%S} "
            f"{event.event_type} user={event.username or '-'} ip={event.source_ip or '-'}")


def make_alert(rule_id, rule_name, severity, entity, reason, events):
    """Build an Alert from the events that triggered the rule."""
    last = max(events, key=lambda e: e.timestamp)
    return Alert(
        alert_id="",
        timestamp=f"{last.timestamp:%Y-%m-%d %H:%M:%S}",
        rule_id=rule_id,
        rule_name=rule_name,
        severity=severity,
        entity=entity,
        reason=reason,
        evidence_lines=[e.line_no for e in events],
        evidence=[describe_event(e) for e in events],
        scenarios=sorted({e.scenario for e in events if e.scenario}),
    )
