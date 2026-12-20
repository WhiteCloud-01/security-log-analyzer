# System Design: Security Log Analyzer

## 1. Architecture
```
 CSV log file
      |
      v
 [Parser: log_parser.py]  --rejected rows--> rejected_rows.csv
      |  Events (common structure)
      v
 [Rule engine: rules.py + config.py]
      |  matches
      v
 [Alert manager: alerts.py]  (severity, ID, evidence)
      |
      v
 [Storage: storage.py] --> alerts.csv / alerts.json / summary.json
      |
      v
 [CLI summary: main.py]        [Evaluation: evaluation.py] --> evaluation.json
```

## 2. Modules
| Module | Responsibility |
|---|---|
| log_parser.py | Read the file, validate each row, build Event objects, report rejected rows |
| config.py | Thresholds and windows for every rule |
| rules.py | R1 to R5 and `run_all_rules()` (sorts events, runs rules, numbers alerts) |
| alerts.py | Alert structure and evidence formatting |
| storage.py | Save alerts, rejected rows and summary to CSV or JSON |
| main.py | Command-line interface and printed report |
| evaluation.py | Compare alerts with labels; precision, recall, F1, FPR, speed |

## 3. Event schema (normalized record)
| Field | Type | Notes |
|---|---|---|
| line_no | int | Line number in the input file (used as evidence) |
| timestamp | datetime | Required, format YYYY-MM-DD HH:MM:SS |
| source | text | auth or app |
| event_type | text | Required |
| username | text | May be empty |
| source_ip | text | Valid IPv4/IPv6 or empty |
| message | text | Free text |
| label, scenario | text | Evaluation only; rules never read them |

A row is rejected when: fewer than 6 columns, missing or invalid timestamp, missing event type, invalid IP.

## 4. Alert schema
| Field | Meaning |
|---|---|
| alert_id | A-0001, A-0002 ... in time order |
| timestamp | Time the last evidence event occurred (when the condition was met) |
| rule_id, rule_name | Which rule fired |
| severity | Low, Medium or High |
| entity | Affected username or IP |
| reason | Plain-English explanation with counts and threshold |
| evidence_lines, evidence | Input line numbers and readable event summaries |

## 5. Rule specifications
| Rule | Logic | Group by |
|---|---|---|
| R1 | 5 or more login_failed events inside 300 s. One alert per burst, then continue after it | username |
| R2 | For each login_success, count login_failed for the same user in the previous 300 s; alert if 3 or more | username |
| R3 | Any account_created or privilege_change event | each event |
| R4 | 20 or more events of any type inside 60 s | source_ip |
| R5 | 5 or more access_denied inside 300 s | username |

## 6. Severity criteria
| Severity | Used when |
|---|---|
| High | The event directly affects access or privileges (R2, R3) or R1 reaches 10 failures |
| Medium | A volume or repetition threshold is exceeded (R1, R4) or R5 reaches 10 denials |
| Low | Repeated denials just above the threshold (R5): worth a look, probably a user mistake |

## 7. Design decisions
- Standard library only, so the project runs anywhere without installs.
- Rules are plain functions with thresholds in one config file, so each alert can be explained.
- Bad input is counted and reported, never silently dropped (FR-02, FR-08).
- Labels are in the data only for evaluation, so detection cannot "cheat".
- Alerts are indicators for an analyst, with no automatic blocking.
