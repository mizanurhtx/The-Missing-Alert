"""Offline, case-isolated comparison of expected, simulated and observed alerts."""
from collections import Counter, defaultdict, deque
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
from uuid import uuid4

from . import __version__
from .rules import Rule, load
from .schema import Case, Suite
from .twin import PROFILES, scenario

SLA = 60
TIPS = {
    "missing": "Compare the unique event count with the source manifest. Check collector delivery and backfill the missing interval.",
    "extra": "Review unexpected record IDs and confirm the source manifest covers this batch.",
    "conflict": "A record ID has different payloads. Resolve the source ID collision before trusting the result.",
    "late": "Inspect collector latency and clock synchronization. Replay after restoring timely delivery.",
    "source": "Check the connector and normalized service name for this case.",
    "alias": "Map src_ip to source_ip at ingestion, then rerun the same case.",
    "field": "Restore the required field or its expected type in the parser and replay the batch.",
    "mismatch": "Compare the selection, grouping keys and time window with the labeled example.",
    "siem": "Compare the SIEM export with the expected alert. Check the deployed rule, routing and suppression policy.",
}


def normalize(value):
    return value.casefold() if isinstance(value, str) else value


def evaluate(case: Case, rule: Rule, repair: bool = False, *, max_lag: int = SLA):
    queues = defaultdict(deque)
    values = defaultdict(Counter)
    seen = {}
    issues = Counter()
    statuses = Counter()
    peak = 0
    first = None
    trace = []
    delays = []
    for idx, event in sorted(enumerate(case.events, 1), key=lambda item: (item[1].timestamp, item[1].received, item[0])):
        delay = (event.received - event.timestamp).total_seconds()
        delays.append(delay)
        fields = event.fields.copy()
        status, detail, count = "matched", "", None
        fingerprint = (event.timestamp, event.source, fields.copy())
        if event.uid in seen:
            status = "duplicate" if seen[event.uid] == fingerprint else "conflict"
        else:
            seen[event.uid] = fingerprint
            if event.source != rule.source:
                status = "source"
            elif delay > max_lag:
                status = "late"
            else:
                for key, expected in rule.selection.items():
                    if key not in fields or type(fields[key]) is not type(expected):
                        status, detail = "field", key
                        break
                    if normalize(fields[key]) != normalize(expected):
                        status = "filtered"
                        break
                if status == "matched":
                    if "source_ip" in rule.groups and "src_ip" in fields:
                        if "source_ip" in fields and fields["source_ip"] != fields["src_ip"]:
                            status, detail = "field", "source_ip"
                        elif "source_ip" not in fields:
                            if repair:
                                fields["source_ip"] = fields["src_ip"]
                                status = "mapped"
                            else:
                                status, detail = "alias", "source_ip"
                    if status in ("matched", "mapped"):
                        keys = rule.groups + ((rule.distinct,) if rule.distinct else ())
                        for key in keys:
                            if not isinstance(fields.get(key), str) or fields[key] == "-":
                                status, detail = "field", key
                                break
        if status in ("matched", "mapped"):
            group = tuple(normalize(fields[k]) for k in rule.groups)
            window, freq = queues[group], values[group]
            while window and (event.timestamp - window[0][0]).total_seconds() >= rule.seconds:
                _, old = window.popleft()
                freq[old] -= 1
                if freq[old] == 0:
                    del freq[old]
            value = normalize(fields[rule.distinct]) if rule.distinct else None
            window.append((event.timestamp, value))
            freq[value] += 1
            count = len(freq) if rule.distinct else len(window)
            peak = max(peak, count)
            if count >= rule.threshold and first is None:
                first = idx
        elif status in TIPS:
            issues[status] += 1
        statuses[status] += 1
        # Only row numbers and rule metadata are exposed. No raw field values or UIDs.
        trace.append(dict(row=idx, time=event.timestamp.isoformat().replace("+00:00", "Z"),
                          delay=delay, status=status, field=detail, count=count))
    difference = case.expected_events - len(seen)
    if difference:
        issues["missing" if difference > 0 else "extra"] = abs(difference)
    fired = first is not None
    mismatch = fired != case.expected
    if mismatch and not issues:
        issues["mismatch"] = 1
    siem = case.siem_alert
    if siem is not None and siem != case.expected:
        issues["siem"] = 1
    verdict = "pass"
    if mismatch:
        verdict = "miss" if case.expected else "unexpected"
    elif issues:
        verdict = "siem" if set(issues) == {"siem"} else "incomplete"
    return dict(id=case.id, rule=rule.key, expected=case.expected, observed=fired,
                siem_alert=siem, verdict=verdict, expected_events=case.expected_events,
                received=len(case.events), unique=len(seen), peak=peak, first=first,
                trace=trace, statuses=dict(statuses), issues=dict(issues),
                max_delay=max(delays, default=None), tips=[TIPS[k] for k in issues])


def replay(suite: Suite, profile="import", repair=False, ruleset=None, *, max_lag: int = SLA):
    if type(max_lag) is not int or max_lag < 0:
        raise ValueError("Latency budget must be a non-negative integer in seconds")
    rules, checksum = ruleset or load()
    if any(case.rule not in rules for case in suite.cases):
        raise ValueError("A case refers to an unknown rule")
    results = [evaluate(c, rules[c.rule], repair, max_lag=max_lag) for c in suite.cases]
    stats = Counter(r["verdict"] for r in results)
    delays = sorted(t["delay"] for r in results for t in r["trace"])
    summary = dict(total=len(results), passed=stats["pass"], missed=stats["miss"],
                   unexpected=stats["unexpected"], incomplete=stats["incomplete"],
                   siem_mismatches=sum("siem" in r["issues"] for r in results),
                   received=len(delays), expected_events=sum(c.expected_events for c in suite.cases),
                   unique=sum(r["unique"] for r in results),
                   duplicates=sum(r["statuses"].get("duplicate", 0) for r in results),
                   matched=sum(r["observed"] for r in results),
                   expected=sum(c.expected for c in suite.cases),
                   p95=delays[(len(delays)*95-1)//100] if delays else None,
                   tested=len({c.rule for c in suite.cases}), rules=len(rules))
    return dict(id=uuid4().hex, version=__version__, created=datetime.now(timezone.utc).isoformat(),
                profile=profile, name=PROFILES.get(profile, "Imported suite"), repair=repair,
                rules_digest=checksum, input_digest=sha256(suite.model_dump_json().encode()).hexdigest(),
                sla=max_lag, rules={k: asdict(rule) for k, rule in rules.items()},
                ok=stats["pass"] == len(results), summary=summary, results=results)


def run(profile, ruleset=None, *, max_lag: int = SLA):
    return replay(scenario(profile), profile, profile in ("mapped", "repaired"), ruleset, max_lag=max_lag)
