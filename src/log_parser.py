"""
log_parser.py
Reads a CSV log file, checks every row, and converts good rows into Event
objects. Bad rows are NOT silently dropped: each one is counted and its
reason is recorded.

Expected columns (header row required):
    timestamp, source, event_type, username, source_ip, message[, label, scenario]
"""
import csv
import ipaddress
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
MIN_COLUMNS = 6   # label and scenario are optional (real logs would not have them)


@dataclass
class Event:
    """One normalized log event (the common structure used by every rule)."""
    line_no: int
    timestamp: datetime
    source: str
    event_type: str
    username: str
    source_ip: str
    message: str
    label: str = ""      # expected answer, used ONLY for evaluation
    scenario: str = ""   # test scenario name, used ONLY for tracing


@dataclass
class RejectedRow:
    line_no: int
    reason: str
    raw: str


@dataclass
class ParseResult:
    events: list
    rejected: list
    blank_lines: int = 0

    @property
    def total_rows(self):
        return len(self.events) + len(self.rejected)


def _parse_row(line_no, row):
    """Return an Event, or raise ValueError with a clear reason."""
    if len(row) < MIN_COLUMNS:
        raise ValueError(f"too few columns ({len(row)} found, {MIN_COLUMNS} needed)")

    row = [field.strip() for field in row]
    timestamp_text, source, event_type, username, source_ip, message = row[:6]

    if not timestamp_text:
        raise ValueError("missing timestamp")
    try:
        timestamp = datetime.strptime(timestamp_text, TIME_FORMAT)
    except ValueError:
        raise ValueError(f"invalid timestamp '{timestamp_text}'")

    if not event_type:
        raise ValueError("missing event_type")

    if source_ip:
        try:
            ipaddress.ip_address(source_ip)
        except ValueError:
            raise ValueError(f"invalid IP address '{source_ip}'")

    label = row[6] if len(row) > 6 else ""
    scenario = row[7] if len(row) > 7 else ""
    return Event(line_no, timestamp, source, event_type, username,
                 source_ip, message, label, scenario)


def parse_log_file(path):
    """Read the CSV file at `path` and return a ParseResult."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {path}")
    if path.suffix.lower() != ".csv":
        raise ValueError(f"Unsupported file type '{path.suffix}' (only .csv is supported)")

    events, rejected, blank_lines = [], [], 0
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader, None)                      # skip the header row
        for row in reader:
            line_no = reader.line_num
            if not row or all(not field.strip() for field in row):
                blank_lines += 1
                continue
            try:
                events.append(_parse_row(line_no, row))
            except ValueError as err:
                rejected.append(RejectedRow(line_no, str(err), ",".join(row)))

    return ParseResult(events, rejected, blank_lines)


if __name__ == "__main__":
    # Quick manual check:  python src/log_parser.py data/sample_logs.csv
    import sys
    file_path = sys.argv[1] if len(sys.argv) > 1 else "data/sample_logs.csv"
    result = parse_log_file(file_path)
    print(f"File           : {file_path}")
    print(f"Rows read      : {result.total_rows}")
    print(f"Accepted       : {len(result.events)}")
    print(f"Rejected       : {len(result.rejected)}")
    for r in result.rejected:
        print(f"  line {r.line_no}: {r.reason}")
