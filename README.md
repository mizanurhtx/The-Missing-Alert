# The Missing Alert

[![Detection assurance](https://github.com/mizanurhtx/The-Missing-Alert/actions/workflows/ci.yml/badge.svg)](https://github.com/mizanurhtx/The-Missing-Alert/actions/workflows/ci.yml)
![Python 3.11–3.13](https://img.shields.io/badge/Python-3.11–3.13-3776AB)
![Local replay](https://img.shields.io/badge/Deployment-local-167657)

**Eleven failed logons. One renamed field. Zero alerts.** The Missing Alert replays security events, explains why an expected alert went missing, and checks a proposed correction against the same evidence.

[Quick start](#quick-start) · [Investigation walkthrough](#investigate-a-missing-alert) · [Bring your own evidence](docs/INPUT.md) · [Engine design](docs/ENGINE.md) · [Security](SECURITY.md)

![Combined incident showing 16 of 20 checks passing, a rolling count of ten, and an excluded eleventh record](docs/dashboard.png)

## Quick start

Choose one method. All active deployments run on [127.0.0.1:8765](http://127.0.0.1:8765). The sample lab needs no SIEM account.

| Method | Start |
|---|---|
| Windows | Extract the ZIP and double-click **Start-Windows.cmd**. Install Python 3.12 first. |
| macOS or Linux | With Python 3.11–3.13 and venv available, run `sh start.sh`. |
| Docker Compose | Run `docker compose up --build` and open the local URL. |
| Offline preview | Open **The-Missing-Alert-Demo.html** in the packaged ZIP. This uses saved synthetic results and has no server, live import or AI. |

The startup scripts install pinned packages into a project-local virtual environment. Internet access is needed for initial dependency installation. Stop the server with Ctrl+C. Docker users can stop the stack with `docker compose down`.

For a manual install in a new Python environment, run the following from the repository root.

```bash
python -m pip install -r requirements.txt -c constraints.txt
python -m missing_alert serve --open
```

## Test a collector delay

After installing the dependencies, run both commands from the project root.

```bash
python -m missing_alert check --profile delay --max-lag-seconds 151 --out reports/early
python -m missing_alert check --profile delay --max-lag-seconds 152 --out reports/boundary
```

The first run intentionally exits 1 with 19 of 20 checks passing. The final MFA event arrives after 152 seconds. The second run accepts that exact boundary and passes all 20 checks. Compare `report.json` in each directory to see the same input digest and different `sla` values. The default stays at 60 seconds. Changing a test budget does not repair collector latency. Keep raw evidence in a separate input directory.

## Investigate a missing alert

1. A fresh dashboard opens **Combined incident**. Three expected alerts are missing. The fourth failed check is a quiet case with no records to support it.
2. Select **Field rename** and **Run replay**. In **AUTH-01**, the first ten records have `source_ip`. Record eleven carries `src_ip`. Choose **Inspect events** to locate the excluded record.
3. Select **Apply mapping & replay**. The input stays identical. The engine accepts the alias, reaches eleven and passes all twenty checks.
4. In **History**, compare the field rename against the mapped run. The comparison distinguishes input changes from rule changes. Export the decision trace or an executive summary.
5. Import [investigate.json](examples/investigate.json). The supplied SIEM observation is quiet. Even after the local mapping is fixed, the external discrepancy needs investigation. [Reproduce it from the CLI](docs/INPUT.md#2-check-external-results).

## What the project measures

| Capability | Evidence |
|---|---|
| Detection regression | [Eight rule pairs](rules) and [twenty positive and negative controls](missing_alert/twin.py) spanning Windows Security and two Entra streams |
| Telemetry integrity | Per-record reasons for schema changes, conflicting IDs, missing data and late delivery, plus duplicate suppression |
| Correlation | Event-time windows, per-group counts, distinct values, exact-boundary tests and an independent reference comparison |
| External validation | Sanitized [Windows export](examples/windows.csv), [example Sentinel projection](examples/sentinel-export.kql) and explicit [SIEM outcomes](examples/observations.csv) |
| Investigation | ATT&CK coverage by case, drill-down, comparison, bounded SQLite history and optional local Ollama summaries |
| Delivery | [Automated Python, Chromium, Windows and Docker checks](.github/workflows/ci.yml), Markdown, JSON and JUnit evidence |

## Use as a CI gate

```bash
python -m pip install -r requirements-dev.txt -c constraints.txt
python -m unittest discover -v
python -m missing_alert check --out reports/baseline
python -m missing_alert check --suite examples/verified.json --out reports/verified
```

To exercise a known failure, run `python -m missing_alert check --profile incident --out reports/incident`. Expect exit **1** and **16/20** checks passing. Use `--profile repaired` for a clean simulated recovery.

| Exit | Meaning |
|---|---|
| 0 | Every case passed |
| 1 | At least one detection, telemetry or SIEM assertion failed |
| 2 | Invalid input, rule configuration or command usage |

The dashboard displays checks that need review even when the server is healthy. HTTP health and detection correctness are separate signals.

## Build and verify

Run `python scripts/build_demo.py` to generate the self-contained preview. In a Git checkout, `python scripts/package_release.py` creates the versioned ZIP under `dist/` using tracked source files and fresh synthetic reports. The [Actions workflow](https://github.com/mizanurhtx/The-Missing-Alert/actions/workflows/ci.yml) tests the release and retains build artifacts.

For the Chromium test, install Playwright in a development environment, run `python -m playwright install chromium` and build the demo. Start the API with a clean temporary history database, then run `python tests/browser_smoke.py` from another terminal.

## Operating boundaries

The application is a single-analyst regression lab. It implements [a limited Sigma correlation profile](docs/ENGINE.md), with no direct production connectors or response actions. Results establish behavior on supplied cases. The synthetic data cannot establish production precision, recall or organization-wide ATT&CK coverage.

See [deployment and AI configuration](docs/OPERATIONS.md) and [security boundaries](SECURITY.md) before using external records.

Built by [Mizanur Rahman](https://github.com/mizanurhtx) · Houston, Texas
