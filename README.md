# The Missing Alert

[![Detection assurance](https://github.com/mizanurhtx/The-Missing-Alert/actions/workflows/ci.yml/badge.svg)](https://github.com/mizanurhtx/The-Missing-Alert/actions/workflows/ci.yml)

**Would your SOC notice if an alert stopped firing?** Replay sanitized events through versioned detection rules, trace a missed alert to the exact record, and compare the result with an exported SIEM observation.

The built-in lab includes 8 correlation rules, 20 labeled checks and 8 replay profiles. A small FastAPI service runs locally with a SQLite history. The dashboard needs no Node build, cloud subscription or external script.

## Start here

On Windows with Python 3.12 installed, run **Start-Windows.cmd** from the extracted project. On macOS or Linux with Python 3.11–3.13, run `sh start.sh`. Both install dependencies into a project-local virtual environment and open [the dashboard](http://127.0.0.1:8765). Alternatively, use `docker compose up --build`.

1. Open **Combined incident**. Three expected alerts are missing and one quiet case is inconclusive.
2. Inspect **AUTH-01**. Row 11 has a renamed source IP field. Only ten events count toward the threshold.
3. Run **Field rename**, then **Apply mapping & replay**. Only the field mapping changes across these two runs. Compare them in **History**.
4. Import [the investigation example](examples/investigate.json) and check why an external SIEM mismatch still needs review.

## Verify from the command line

```bash
python -m pip install -r requirements-dev.txt -c constraints.txt
python -m unittest discover -v
python -m missing_alert check --out reports/baseline
python -m missing_alert check --suite examples/verified.json
python scripts/build_demo.py
```

The gate exits 0 for a passing replay, 1 for a failed check and 2 for invalid input. The generated offline preview in `dist/` contains the built-in results only.

## Scope

Use this single-user lab with sanitized data on a trusted workstation. The engine evaluates a documented subset of Sigma-style correlation rules. SIEM outcomes are user-supplied observations. The software has no production credentials and makes no changes to your SIEM.
