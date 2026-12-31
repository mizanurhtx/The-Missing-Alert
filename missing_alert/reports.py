"""Portable reports and optional, advisory-only assistance."""
import json
from http.client import HTTPConnection
from xml.etree import ElementTree as ET

from .engine import TIPS


def markdown(report):
    s = report["summary"]
    state = "PASS" if report["ok"] else "REVIEW REQUIRED"
    lines = ["# The Missing Alert", "", f'**{state}** · {report["name"]} · {report["created"]}', "",
             f'{s["passed"]}/{s["total"]} checks passed across {s["tested"]} of {s["rules"]} rules. '
             f'{s["missed"]} missed, {s["unexpected"]} unexpected, {s["incomplete"]} incomplete. '
             f'{s["siem_mismatches"]} SIEM mismatches (may overlap).', "",
             f'{s["unique"]}/{s["expected_events"]} expected unique records received. '
             f'{s["duplicates"]} duplicate deliveries. Latency budget {report["sla"]} seconds.', "",
             "| Case | Rule | Expected | Replay | SIEM | Verdict |",
             "|---|---|---|---|---|---|"]
    yn = {True: "Alert", False: "Quiet", None: "N/A"}
    for c in report["results"]:
        lines.append(f'| {c["id"]} | {c["rule"]} | {yn[c["expected"]]} | '
                     f'{yn[c["observed"]]} | {yn[c["siem_alert"]]} | {c["verdict"]} |')
    lines += ["", "## Follow-up", ""]
    if report["ok"]:
        lines.append("No failed checks in this input. Keep the reference run for comparison.")
    for result in report["results"]:
        if result["tips"]:
            lines.append(f'* **{result["id"]}** ' + " ".join(result["tips"]))
    lines += ["", "## Evidence", "", f'* Run `{report["id"]}`',
              f'* Rules `{report["rules_digest"]}`', f'* Input `{report["input_digest"]}`',
              f'* Engine {report["version"]}, source alias enabled = {report["repair"]}', "",
              "Local replay only. SIEM outcomes, if supplied, are operator-provided observations. "
              "Synthetic results do not establish production coverage.", ""]
    return "\n".join(lines)


def junit(report):
    s = report["summary"]
    root = ET.Element("testsuite", name="detection-replay", tests=str(s["total"]),
                      failures=str(s["total"] - s["passed"]))
    for c in report["results"]:
        node = ET.SubElement(root, "testcase", name=c["id"], classname=c["rule"])
        if c["verdict"] != "pass":
            ET.SubElement(node, "failure", message=c["verdict"]).text = " ".join(c["tips"])
    return ET.tostring(root, encoding="unicode")


def explain(report, model):
    """Send numbers and fixed reason codes only. No user fields, IDs or tools."""
    codes = sorted({code for case in report["results"] for code in case["issues"] if code in TIPS})
    payload = {"model": model, "stream": False,
               "system": "Summarize this detection QA report in three sentences. Suggest one safe verification. "
                         "No commands. Distinguish simulated results from real incidents.",
               "prompt": json.dumps({"summary": report["summary"], "findings": [TIPS[c] for c in codes]}),
               "options": {"temperature": 0, "num_predict": 200}}
    client = HTTPConnection("127.0.0.1", 11434, timeout=30)
    try:
        client.request("POST", "/api/generate", json.dumps(payload),
                       {"Content-Type": "application/json"})
        response = client.getresponse()
        if response.status != 200:
            raise ValueError("Model unavailable")
        result = json.loads(response.read(65537))
        if not isinstance(result, dict) or not isinstance(result.get("response"), str) or not result["response"].strip():
            raise ValueError("Empty response")
        return result["response"].strip()[:1800]
    finally:
        client.close()
