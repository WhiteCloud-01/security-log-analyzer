"""
config.py
All rule thresholds live here, so they can be changed without touching the rules.
A "window" is measured in seconds and is INCLUSIVE: events exactly
window_seconds apart still count as being in the same window.
"""

THRESHOLDS = {
    # R1: this many failed logins for one username inside the window
    "R1": {"count": 5, "window_seconds": 300, "high_at": 10},
    # R2: this many failed logins for one username before a success
    "R2": {"failures": 3, "window_seconds": 300},
    # R4: this many events from one IP inside the window
    "R4": {"count": 20, "window_seconds": 60},
    # R5: this many access_denied events for one username inside the window
    "R5": {"count": 5, "window_seconds": 300, "medium_at": 10},
}

# R3: event types that count as a privileged account change
PRIVILEGED_EVENT_TYPES = {"account_created", "privilege_change"}
