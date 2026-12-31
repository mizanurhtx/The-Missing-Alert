# Working with sanitized evidence

Use an isolated test environment and a window with independently known outcomes. Each case represents one detection and one population of events. The boolean outcome asks whether **at least one** matching group should alert. Split independent groups into separate cases when each group must fire.

## 1. Run a Windows CSV example

Use a new folder under `local/` for evidence. The paths below assume the project root and an activated virtual environment.

```bash
python -m missing_alert convert examples/windows.csv --rule failed_logons --count 11 --expect alert --output windows-case.json
python -m missing_alert check --suite windows-case.json --observations examples/observations.csv --out reports/windows
```

This example yields one pass. The converter creates a new file and refuses to overwrite it. It assigns `WIN-01` as the case ID and creates a stable identifier per computer and record ID within the batch. The converter supports `failed_logons` and `many_accounts`. Use `--expect quiet` for a reviewed negative. Set `--count` from a trusted source manifest before filtering or transport. Deriving the count from the same incomplete file would hide loss.

The seven CSV columns are required, in any order. Header names are case-sensitive. Export as UTF-8. Preserve consistent pseudonyms per user, host and address. Empty or dash placeholders fail validation. Unknown headers fail closed.

| Column | Meaning |
|---|---|
| TimeCreated | Event timestamp with UTC offset |
| TimeReceived | Collector receipt timestamp with UTC offset |
| EventID | Numeric Windows event identifier |
| RecordId | Identifier unique within one computer and log epoch |
| Computer | Computer pseudonym |
| TargetUserName | Account pseudonym |
| IpAddress | Consistent address or address pseudonym |

For a Microsoft Sentinel lab, [this KQL projection](../examples/sentinel-export.kql) illustrates the [SecurityEvent schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent). It reads one example host and UTC window. Review the query against your workspace and pseudonymize identifiers before export. [ingestion_time()](https://learn.microsoft.com/en-us/kusto/query/ingestion-time-function) is approximate and may be absent. Use recorded receipt times when possible. The 60-second lab budget may classify normal batch delivery as late. A late result alone is insufficient to conclude the SIEM missed a detection.

## 2. Check external results

Prepare a reviewed CSV with exactly this header and one row per case.

```csv
case_id,rule,observed
WIN-01,failed_logons,alert
```

Match the actual SIEM rule version, entities and time range, then wait for the scheduled evaluation and ingestion lag. Use `quiet` only when the complete observation window was reviewed. Missing or extra rows, duplicate IDs, unknown rules and mixed evidence are errors. The join compares by case ID and rule. The operator verifies run, source, timestamps, suppression and entity identity. An empty alert export does not establish a reviewed negative.

Use either this file with `--observations` or a `siem_alert` boolean on every JSON case. Both methods preserve the independent expected result. For example, [investigate.json](../examples/investigate.json) intentionally fails twice.

```bash
python -m missing_alert check --suite examples/investigate.json
python -m missing_alert check --suite examples/investigate.json --repair
```

The second run reaches the local threshold. The external observation remains quiet, so both commands exit 1. Rerun the test in the authorized lab and collect fresh evidence before resolving the discrepancy.

## 3. Supply a JSON suite

```json
{
  "cases": [{
    "id": "CASE-01",
    "rule": "new_account",
    "expected": true,
    "expected_events": 1,
    "events": [{
      "uid": "record-1",
      "timestamp": "2026-11-30T08:00:10Z",
      "received": "2026-11-30T08:00:12Z",
      "source": "windows_security",
      "fields": {"EventID": 4720, "scope": "local", "host": "WS-01"}
    }]
  }]
}
```

The dashboard accepts strict JSON. The CLI can generate complete examples with `python -m missing_alert sample baseline --output sample.json`. Replaying a generated file uses its events and expectations. For the mapped and recovery fixtures, pass `--repair` to enable their source IP alias.

* Limit each input to 2,000,000 bytes, 100 cases and 5,000 events total. Split large exports into independent cases without cutting a correlation window.
* Use one unique case ID per suite. Identifiers are 1–64 ASCII letters, digits, underscores, dots or hyphens, starting with a letter or digit. Field names start with a letter and use letters, digits or underscores.
* Each event requires an ID unique within its case, source, flat field map and two timezone-aware ISO timestamps. Receipt must be at or after event time. Strings are trimmed. Grouping keys must be strings. Numeric fields are nonnegative integers.
* A missing source can be tested with a positive expected event count and an empty event list. Each nonempty case should target the specific rule's data contract. Unrelated record types may fail field validation.
* Run `python -m missing_alert check --suite path/to/suite.json --out reports/run01`. A dedicated output directory prevents replacing earlier reports. Keep raw evidence, generated cases and reports outside source control.

## API

The default base URL is `http://127.0.0.1:8765`. Use a JSON content type and the `X-TMA: 1` header for POST. The header indicates an intentional client request and carries no secret.

```bash
curl -fsS http://127.0.0.1:8765/healthz
curl -fsS -H 'X-TMA: 1' -H 'Content-Type: application/json' --data '{"profile":"baseline"}' http://127.0.0.1:8765/api/runs
curl -fsS -H 'X-TMA: 1' -H 'Content-Type: application/json' --data-binary @examples/verified.json http://127.0.0.1:8765/api/runs
```

| Method | Route | Purpose |
|---|---|---|
| GET | /api/config | Profiles, version and model availability |
| GET | /api/runs | Newest 50 summaries |
| POST | /api/runs | Create a replay from a profile or suite. An optional repair boolean can accompany cases |
| GET | /api/runs/{id} | Full report and event decisions |
| GET | /api/runs/{id}/report | Markdown summary |
| POST | /api/runs/{id}/explain | Optional local model summary with an empty JSON object |

HTTP 201 means evaluation completed. Check the returned `ok` boolean to make a gate decision. Invalid evidence returns 422 or 413. Unknown or expired runs return 404.
