# What the engine evaluates

## Data flow

```mermaid
flowchart TD
    A[Source manifest and truth labels] --> C[Validate isolated cases]
    B[Sanitized export or lab stream] --> C
    C --> D[Sort by event time and deduplicate]
    D --> E[Check source, latency and field contract]
    F[Versioned rule pair] --> G[Group and count in rolling windows]
    E --> G
    G --> H[Compare expected and replay outcomes]
    I[Optional reviewed SIEM outcomes] --> H
    H --> J[CLI gate and evidence files]
    H --> K[Local API and SQLite run history]
```

### Correlation

Each [rule file](../rules) contains a base selection and a correlation referencing it by name. The engine implements a local subset of the [Sigma correlation specification](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html). It uses explicitly normalized service names and fields. There is no automatic mapping to SIEM-native schemas, general Sigma interpreter or backend translation.

The loader accepts a single selection of exact text or integer values joined with AND, a group list, a positive interval in s/m/h, and an event_count or value_count with gt or gte. Unknown structures, duplicate keys and unsupported expressions fail. String matching uses case folding. Field names and service identifiers are case-sensitive. Rules are trusted deployment files. Restart the local API after changes.

For each eligible record at time t the engine processes events in **(t − window, t]** for that group. It evicts old rows before counting the new one. Distinct counts use a frequency map so repeated values expire correctly. Equal timestamps sort by receipt time, then input order. Sorting costs O(n log n). Each eligible row enters and leaves its group queue at most once. Peak memory is O(n) including the redacted decision trace.

A check records whether any qualifying group crossed the threshold, the maximum count and the original input row of the first crossing. The chart shows the current event's group count in time order. A red marker identifies an excluded record. It does not quantify the number of incidents.

### Rules and control cases

| Rule | Technique | Required match | Group and threshold |
|---|---|---|---|
| failed_logons | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Windows 4625 | 11 per user and source IP in 5 minutes |
| many_accounts | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Windows 4625 | 5 distinct users per source IP in 5 minutes |
| mfa_denials | [T1621](https://attack.mitre.org/techniques/T1621/) | Denied MFA | 4 per user in 2 minutes |
| admin_group | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | Windows 4732, local Administrators SID | One per host |
| new_account | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Windows 4720 with local scope | One per host |
| new_task | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Windows 4698, unapproved | One per host |
| cloud_login | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | High-risk successful sign-in | One per user |
| app_credential | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) | Successful credential addition | One per app |

These are example policies. Some fields require upstream enrichment, including task approval, account scope and risk. Administrative actions can be legitimate. ATT&CK mappings describe related behaviors, not confirmed compromise or enterprise-wide coverage.

### Fault profiles

| Profile | Passing checks | Intent |
|---|---:|---|
| baseline | 20 | Reference controls |
| drift | 19 | Renamed field on the eleventh failed logon |
| mapped | 20 | Same drift input with one explicitly allowed alias |
| outage | 18 | No Entra audit records, including the negative case |
| delay | 19 | A 152-second delay on the final MFA denial |
| duplicate | 20 | Retransmission at the ten-event boundary |
| incident | 16 | Combined rename, outage, delay and retransmission |
| repaired | 20 | Simulated redelivery on time, alias handling and deduplication |

The lab models three event sources and their transport faults. It creates data in memory and never changes endpoint or cloud settings. The repaired profile simulates a fresh delivery. Only drift and mapped hold the complete event input constant while changing the mapping.

The failure threshold and the AUTH-04 cadence follow the author's [earlier SIEM lab](https://github.com/mizanurhtx/SIEM-Detection-Engineering). AUTH-04 has eight events spaced 61 seconds apart. Its peak is five, so the correct local outcome is quiet.

### Gate decisions

* The default receipt budget is 60 seconds. The CLI accepts a nonnegative integer via `--max-lag-seconds`. Receipt exactly at the budget is included. Reports record the applied budget in `sla`. Grouping and distinct fields containing a single dash are treated as missing values.
* Deduplication uses the per-case UID. The same timestamp, source and fields constitute a retry. Receipt time can differ. Conflicting payloads fail the gate. The first record in sorted order is retained.
* Missing records are inferred from the expected count. Counts alone cannot detect replacement by a different event. Raw event fields are omitted from the report. Keep your own protected source manifest for forensic verification.
* A missing alert or unexpected alert takes precedence over incomplete input and external mismatches in the main verdict. The issues map retains every detected reason. Any unresolved issue fails the case. A negative case with no data fails as incomplete.
* Pass rate uses all cases. A SIEM mismatch may overlap a local failure. P95 uses nearest rank on received records, including retransmissions.
* Digests identify serialized input and ordered rule contents. A digest is not a digital signature. The lab implements neither evidence custody nor tamper-proof storage.

### Extend the pack

Copy a rule pair, change both names, set the file stem to the correlation name and make the reference point to the base selection. Add positive and negative cases, including boundaries, to the workload. Update the profile counts and dashboard assertions deliberately. Use `python -m missing_alert check --rules rules --suite examples/verified.json` for targeted verification, then run the complete suite. Validate field mappings and deployed correlation semantics in a separate authorized environment.
