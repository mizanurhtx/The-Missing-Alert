"""Import an explicit subset of a flattened Windows Security export."""
import csv
from pathlib import Path
from .schema import MAX_BYTES, MAX_EVENTS, Suite, Case, Event


def convert(path: Path, rule: str, expected: bool, count: int) -> Suite:
    columns = {"TimeCreated", "TimeReceived", "EventID", "RecordId", "Computer",
               "TargetUserName", "IpAddress"}
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("CSV exceeds 2 MB")
    events = []
    records = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.DictReader(stream, strict=True)
        try:
            if set(rows.fieldnames or []) != columns or len(rows.fieldnames) != len(columns):
                raise ValueError("Expected exactly the seven Windows export columns")
            for row in rows:
                if len(events) >= MAX_EVENTS or None in row or any(
                        not val or val.strip() in ("", "-") for val in row.values()):
                    raise ValueError("Invalid row or oversized input")
                if not row["EventID"].isascii() or not row["EventID"].isdecimal() or len(row["EventID"]) > 6:
                    raise ValueError("EventID must be numeric")
                key = (row["Computer"].casefold(), row["RecordId"])
                uid = records.setdefault(key, f"row{len(records) + 1}")
                events.append(Event(uid=uid, source="windows_security",
                                    timestamp=row["TimeCreated"], received=row["TimeReceived"],
                                    fields={"EventID": int(row["EventID"]), "user": row["TargetUserName"],
                                            "source_ip": row["IpAddress"]}))
        except csv.Error as exc:
            raise ValueError("Invalid CSV quoting") from exc
    suite = Suite(cases=[Case(id="WIN-01", rule=rule, expected=expected,
                              expected_events=count, events=events)])
    if len(suite.model_dump_json().encode()) > MAX_BYTES:
        raise ValueError("Converted suite exceeds 2 MB. Split by independent cases.")
    return suite
