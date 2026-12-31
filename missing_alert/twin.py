"""Deterministic reference workload. Faults change data transport, never truth labels."""
from datetime import datetime, timedelta, timezone

from .schema import Case, Event, Suite

PROFILES = {
    "baseline": "Healthy baseline",
    "drift": "Field rename",
    "mapped": "Field mapping fixed",
    "outage": "Missing source",
    "delay": "Ingestion delay",
    "duplicate": "Duplicate delivery",
    "incident": "Combined incident",
    "repaired": "Recovery replay",
}

WIN, SIGN, AUDIT = "windows_security", "entra_signin", "entra_audit"
START = datetime(2026, 11, 30, 8, 0, 10, tzinfo=timezone.utc)


def events(count, gap=24, source=WIN, **fields):
    items = []
    for i in range(count):
        stamp = START + timedelta(seconds=i * gap)
        items.append(Event(uid=f"e{i+1}", timestamp=stamp, received=stamp + timedelta(seconds=2),
                           source=source, fields=fields.copy()))
    return items


def logons(count, gap=24, users=1):
    items = events(count, gap, EventID=4625, user="jdoe", source_ip="203.0.113.45")
    if users > 1:
        for i, e in enumerate(items):
            e.fields["user"] = f"acct-{i % users}"
    return items


def workload():
    cases = []

    def add(name, key, expected, rows):
        cases.append(Case(id=name, rule=key, expected=expected,
                          expected_events=len(rows), events=rows))

    add("AUTH-01", "failed_logons", True, logons(11))
    add("AUTH-02", "failed_logons", False, logons(10))
    add("AUTH-03", "failed_logons", False, logons(11, users=2))
    add("AUTH-04", "failed_logons", False, logons(8, 61))
    add("AUTH-05", "failed_logons", False, logons(11, 30))
    add("AUTH-06", "failed_logons", True, list(reversed(logons(12))))
    add("DIST-01", "many_accounts", True, logons(7, users=5))
    add("DIST-02", "many_accounts", False, logons(9, users=4))
    add("MFA-01", "mfa_denials", True, events(4, 29, SIGN, action="mfa_denied", user="u1"))
    add("MFA-02", "mfa_denials", False, events(3, 20, SIGN, action="mfa_denied", user="u1"))
    for n, (sid, scope, approval, risk, outcome) in enumerate([
        ("S-1-5-32-544", "local", "unapproved", "high", "success"),
        ("S-1-5-32-545", "domain", "approved", "low", "failure")
    ], 1):
        yes = n == 1
        add(f"GRP-0{n}", "admin_group", yes,
            events(1, EventID=4732, group_sid=sid, host="WS-01"))
        add(f"USER-0{n}", "new_account", yes,
            events(1, EventID=4720, scope=scope, host="WS-02"))
        add(f"TASK-0{n}", "new_task", yes,
            events(1, EventID=4698, approval=approval, host="WS-02"))
        add(f"CLOUD-0{n}", "cloud_login", yes,
            events(1, source=SIGN, user="u2", risk=risk, action="sign_in", outcome="success"))
        add(f"APP-0{n}", "app_credential", yes,
            events(1, source=AUDIT, app="portal", action="add_app_credential", outcome=outcome))
    return Suite(cases=cases)


def scenario(profile):
    if profile not in PROFILES:
        raise ValueError("Unknown profile")
    suite = workload()
    for case in suite.cases:
        if profile in ("drift", "mapped", "incident", "repaired") and case.id == "AUTH-01":
            fields = case.events[-1].fields
            fields["src_ip"] = fields.pop("source_ip")
        if profile in ("outage", "incident") and case.rule == "app_credential":
            case.events.clear()
        if profile in ("delay", "incident") and case.id == "MFA-01":
            case.events[-1].received += timedelta(seconds=150)
        if profile in ("duplicate", "incident", "repaired") and case.id == "AUTH-02":
            case.events.append(case.events[0].model_copy(deep=True))
    return suite
