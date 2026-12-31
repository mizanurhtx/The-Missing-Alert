"""Join explicit SIEM positives and reviewed negatives to an independent test suite."""
import csv
from pathlib import Path
from .schema import MAX_BYTES, Suite


def join(suite: Suite, path: Path) -> Suite:
    if any(case.siem_alert is not None for case in suite.cases):
        raise ValueError("The suite already contains SIEM observations")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("Observation CSV exceeds 2 MB")
    expected = {c.id: c.rule for c in suite.cases}
    decisions = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.reader(stream, strict=True)
        try:
            if next(rows, []) != ["case_id", "rule", "observed"]:
                raise ValueError("Expected case_id,rule,observed")
            for row in rows:
                if len(row) != 3:
                    raise ValueError("Invalid SIEM observation row")
                case_id, rule, observed = row
                if expected.get(case_id) != rule or case_id in decisions:
                    raise ValueError("Unknown, mismatched or duplicate observation")
                if observed not in ("alert", "quiet"):
                    raise ValueError("Observation must be alert or quiet")
                decisions[case_id] = observed == "alert"
        except csv.Error as exc:
            raise ValueError("Invalid CSV quoting") from exc
    if expected.keys() != decisions.keys():
        raise ValueError("Incomplete SIEM observations. Missing evidence is not a negative.")
    return Suite(cases=[c.model_copy(update={"siem_alert": decisions[c.id]}) for c in suite.cases])
