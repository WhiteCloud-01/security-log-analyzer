# Security Log Analyzer and Automated Alert System

A small, explainable, rule-based security log analyzer written in Python.
It reads a CSV log file, validates and normalizes each record, applies five
transparent detection rules and produces alerts with severity and supporting
evidence. It is an **educational prototype**, not a replacement for a SIEM.

University of Management & Technology, Department of INFS (individual project).

## Features
- Parses CSV logs; malformed rows are counted, reported and never crash the program
- Five detection rules with configurable thresholds (R1 to R5)
- Every alert has an ID, time, rule, severity, affected entity, reason and evidence line numbers
- Results saved as CSV and JSON, plus a summary and a list of rejected rows
- Evaluation script: precision, recall, F1-score, false-positive rate, processing time
- 38 automated tests (positive, negative, boundary, malformed input, integration)

## Requirements
- Python 3.9 or newer (tested on 3.12). No external packages: only the standard library.

## Project structure
```
data/    sample_logs.csv, generate_logs.py, DATA_DICTIONARY.md
src/     main.py, log_parser.py, rules.py, alerts.py, config.py, storage.py, evaluation.py
tests/   test_parser.py, test_rules.py, test_main.py, test_evaluation.py
docs/    DESIGN.md, project proposal
output/  results written here when the program runs
```

## Usage
Run all commands from the project folder.
```
python src/main.py                                  # analyze data/sample_logs.csv
python src/main.py --input my_logs.csv              # analyze another CSV file
python src/main.py --output results --format json  # choose output folder and format
python src/main.py --quiet                          # save files, print nothing
python src/evaluation.py                            # metrics against the labels
python src/evaluation.py --benchmark                # also measure speed
python -m unittest discover tests -v                # run all tests
python data/generate_logs.py                        # re-create the sample dataset
```

## Input format
CSV with a header row and these columns:
`timestamp,source,event_type,username,source_ip,message[,label,scenario]`
Timestamp format: `YYYY-MM-DD HH:MM:SS`. `label` and `scenario` are optional and used
only for evaluation. See `data/DATA_DICTIONARY.md`.

## Detection rules
| Rule | Detects | Default threshold | Severity |
|---|---|---|---|
| R1 | Repeated failed logins (per username) | 5 in 300 s | Medium, High at 10+ |
| R2 | Successful login after failures (per username) | 3 failures in 300 s | High |
| R3 | Privileged account change | any account_created or privilege_change | High |
| R4 | Unusual activity volume (per source IP) | 20 events in 60 s | Medium |
| R5 | Repeated access denied (per username) | 5 in 300 s | Low, Medium at 10+ |

Thresholds are in `src/config.py`. A window is inclusive: events exactly
`window_seconds` apart count as inside the same window.

## Output files (folder `output/`)
`alerts.csv`, `alerts.json`, `rejected_rows.csv`, `summary.json`, `evaluation.json`

## Privacy and security
- Only synthetic data is included. Attacker IPs use the documentation range 203.0.113.0/24.
- No passwords, tokens or secrets are read, stored or hard-coded.
- Only `.csv` input is accepted; log content is never executed.
- The tool only reads and reports. It never blocks accounts or changes systems.

## Known limitations
- Small synthetic dataset written by the author: metrics show the rules behave as designed, not real-world accuracy.
- Fixed time windows can miss slow attacks (scenario H2) and flag harmless bursts (H1, H3).
- Rules look at one field combination at a time; there is no correlation across sources.
- Only one CSV format is supported; no real-time monitoring.
- Alerts are indicators that need investigation. They do not prove an attack.
