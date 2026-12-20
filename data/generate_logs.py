"""
generate_logs.py
Creates a synthetic security log file (sample_logs.csv) for the
Security Log Analyzer project.  All data is FAKE: no real users, no real IPs.
Attacker IPs use 203.0.113.x (reserved for documentation, RFC 5737).

Run:  python data/generate_logs.py
"""
import csv
import random
from datetime import datetime, timedelta

random.seed(42)  # same output every time (reproducible)

OUT_FILE = "data/sample_logs.csv"
HEADER = ["timestamp", "source", "event_type", "username", "source_ip",
          "message", "label", "scenario"]
FMT = "%Y-%m-%d %H:%M:%S"
DAY = datetime(2026, 12, 1)

rows = []   # each row = list of 8 fields


def add(t, event, user, ip, msg, label, scenario, source="auth"):
    rows.append([t.strftime(FMT), source, event, user, ip, msg, label, scenario])


# ---------- 1. NORMAL background activity ----------
users = {"ali": "192.168.1.10", "sara": "192.168.1.11", "ahmed": "192.168.1.12",
         "fatima": "192.168.1.13", "usman": "192.168.1.14", "hina": "192.168.1.15",
         "bilal": "192.168.1.16", "zainab": "192.168.1.17"}

for user, ip in users.items():
    login = DAY + timedelta(hours=random.randint(8, 10), minutes=random.randint(0, 59),
                            seconds=random.randint(0, 59))
    add(login, "login_success", user, ip, "Login ok", "normal", "normal")
    for _ in range(random.randint(4, 6)):
        t = login + timedelta(minutes=random.randint(10, 400), seconds=random.randint(0, 59))
        add(t, "file_access", user, ip, "Opened shared document", "normal", "normal", "app")
    # one harmless typo (single failed login, then success) for some users
    if random.random() < 0.5:
        t = login - timedelta(minutes=3)
        add(t, "login_failed", user, ip, "Wrong password", "normal", "normal_typo")
    add(login + timedelta(hours=8, minutes=random.randint(0, 30)),
        "logout", user, ip, "Logout", "normal", "normal")

# a few ordinary access-denied events (below threshold, spaced out)
add(DAY + timedelta(hours=11, minutes=5), "access_denied", "sara", "192.168.1.11",
    "Denied: /finance/report.xlsx", "normal", "normal_denied", "app")
add(DAY + timedelta(hours=14, minutes=40), "access_denied", "usman", "192.168.1.14",
    "Denied: /hr/salaries.xlsx", "normal", "normal_denied", "app")

# ---------- 2. SUSPICIOUS scenarios ----------
def burst(start, n, gap, event, user, ip, msg, label, scenario, source="auth"):
    t = start
    for _ in range(n):
        add(t, event, user, ip, msg, label, scenario, source)
        t += timedelta(seconds=gap)
    return t


# S1  R1 only: 6 failed logins in ~1 min, no success
burst(DAY + timedelta(hours=2, minutes=10), 6, 10, "login_failed", "admin",
      "203.0.113.5", "Wrong password", "suspicious", "S1_R1_bruteforce")

# S2  R1 + R2: 6 failed logins then success on same account
t = burst(DAY + timedelta(hours=3, minutes=20), 6, 8, "login_failed", "ahmed",
          "203.0.113.9", "Wrong password", "suspicious", "S2_R1_R2_bruteforce_success")
add(t, "login_success", "ahmed", "203.0.113.9", "Login ok",
    "suspicious", "S2_R1_R2_bruteforce_success")

# S3  R2 only: 3 failed logins (below R1) then success
t = burst(DAY + timedelta(hours=4, minutes=30), 3, 15, "login_failed", "fatima",
          "203.0.113.20", "Wrong password", "suspicious", "S3_R2_only")
add(t, "login_success", "fatima", "203.0.113.20", "Login ok", "suspicious", "S3_R2_only")

# S4  R3: privileged account changes
add(DAY + timedelta(hours=5, minutes=15), "account_created", "backdoor01", "203.0.113.5",
    "New account created by admin", "suspicious", "S4_R3_priv_change")
add(DAY + timedelta(hours=5, minutes=16), "privilege_change", "backdoor01", "203.0.113.5",
    "User added to group Administrators", "suspicious", "S4_R3_priv_change")

# S5  R4: unusual volume - 25 events from one IP inside 50 seconds
burst(DAY + timedelta(hours=6, minutes=0), 25, 2, "file_access", "usman",
      "203.0.113.77", "Downloaded file", "suspicious", "S5_R4_high_volume", "app")

# S6  R5: 6 access-denied events in 2 minutes
burst(DAY + timedelta(hours=7, minutes=45), 6, 20, "access_denied", "hina",
      "192.168.1.15", "Denied: /admin/config", "suspicious", "S6_R5_access_denied", "app")

# ---------- 3. BOUNDARY / NEGATIVE cases (should NOT alert) ----------
# B1  4 failed logins (one below R1 threshold of 5), no success
burst(DAY + timedelta(hours=9, minutes=50), 4, 20, "login_failed", "bilal",
      "192.168.1.16", "Wrong password", "normal", "B1_below_threshold")
# B2  2 failed logins then success (below R2 threshold of 3)
t = burst(DAY + timedelta(hours=12, minutes=10), 2, 20, "login_failed", "zainab",
          "192.168.1.17", "Wrong password", "normal", "B2_below_R2")
add(t, "login_success", "zainab", "192.168.1.17", "Login ok", "normal", "B2_below_R2")
# B3  failed logins spread far apart (not inside one 5-minute window)
for i in range(5):
    add(DAY + timedelta(hours=13 + i, minutes=7), "login_failed", "sara",
        "192.168.1.11", "Wrong password", "normal", "B3_spread_out")
# B4  EXACTLY 5 failed logins inside the window (at threshold -> must alert)
burst(DAY + timedelta(hours=16, minutes=20), 5, 30, "login_failed", "ali",
      "203.0.113.31", "Wrong password", "suspicious", "B4_exactly_threshold")

# ---------- 3b. HARD cases (the rules get these WRONG on purpose) ----------
# H1  Authorized admin creates a helpdesk account (benign, but R3 will flag it -> false positive)
add(DAY + timedelta(hours=10, minutes=30), "account_created", "helpdesk02", "192.168.1.5",
    "New account created by admin (approved ticket 1042)", "normal", "H1_authorized_admin_change")
add(DAY + timedelta(hours=10, minutes=31), "privilege_change", "helpdesk02", "192.168.1.5",
    "User added to group Helpdesk-Admins (ticket 1042)", "normal", "H1_authorized_admin_change")

# H2  Slow "low and slow" guessing: 5 failures, 130 s apart (suspicious, but never 5 inside
#     300 s, so R1 misses it -> false negative)
burst(DAY + timedelta(hours=18, minutes=0), 5, 130, "login_failed", "usman",
      "203.0.113.88", "Wrong password", "suspicious", "H2_slow_bruteforce")

# H3  Legitimate user forgot a password: 5 quick failures, then gives up (benign, but R1
#     will flag it -> false positive)
burst(DAY + timedelta(hours=15, minutes=30), 5, 10, "login_failed", "hina",
      "192.168.1.15", "Wrong password", "normal", "H3_forgot_password")

# ---------- 4. sort by time, then insert MALFORMED rows ----------
rows.sort(key=lambda r: r[0])

malformed = [
    ["", "auth", "login_failed", "ali", "192.168.1.10", "Missing timestamp", "malformed", "M1"],
    ["not-a-time", "auth", "login_success", "sara", "192.168.1.11", "Bad timestamp", "malformed", "M2"],
    ["2026-12-01 10:00:00", "auth", "login_failed"],               # too few columns
    ["2026-13-45 99:99:99", "auth", "login_failed", "ahmed", "10.0.0.1", "Impossible date", "malformed", "M4"],
    ["2026-12-01 11:00:00", "auth", "", "usman", "192.168.1.14", "Missing event type", "malformed", "M5"],
    ["2026-12-01 12:00:00", "auth", "login_failed", "hina", "999.999.1.1", "Invalid IP", "malformed", "M6"],
]
for m in malformed:
    rows.insert(random.randint(5, len(rows) - 5), m)

with open(OUT_FILE, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(HEADER)
    w.writerows(rows)

print(f"Wrote {len(rows)} data rows to {OUT_FILE}")
