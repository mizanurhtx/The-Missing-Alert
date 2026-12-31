# Operator guide

## Local service

The dashboard runs one FastAPI process with static JavaScript and CSS. SQLite stores recent runs. The bundled Windows and Unix launchers use the pinned dependency constraints. To start again without contacting a package index, run the virtual environment's Python directly.

```powershell
.\.venv\Scripts\python.exe -m missing_alert serve --open
```

```bash
.venv/bin/python -m missing_alert serve --open
```

Choose another port with `--port 8877`. Start from the project root. The default database is `data/runs.sqlite`. Set `TMA_DB` before startup for a different private location. If separate instances share one database, history is shared. Use an isolated database for tests. A running service loads its rules once. After changing rules, stop the server and restart.

The health endpoint checks database access and reports engine version and loaded rule count. Open [the health check](http://127.0.0.1:8765/healthz) if the dashboard does not load. An occupied port, an unsupported interpreter or missing write access to the database directory can prevent startup. Review terminal errors locally.

## Optional advisory summaries

Install and start Ollama on the same workstation and use an already installed local model listed by `ollama list`. Set the variable only in the process starting the native Python service.

```powershell
$env:TMA_MODEL = "your-installed-local-model"
.\.venv\Scripts\python.exe -m missing_alert serve
```

Click **Local AI summary** on the overview to request a draft. The adapter uses the [Ollama generate endpoint](https://docs.ollama.com/api/generate) at 127.0.0.1:11434. It permits one request at a time and uses a 30-second socket timeout. It does not pull models. A disabled or unavailable model leaves deterministic findings intact. Remove the environment variable and restart to disable it. The supplied Compose stack intentionally has no access to a host model.

## Failure review

1. Export evidence before changing a rule. Record the input digest, rule digest, alias setting, software version and run ID.
2. Review the trace in event-time order and identify the first record where the supported data contract diverges.
3. Restore known-good delivery or add a reviewed mapping. Preserve negative controls and cases on both sides of the threshold.
4. Compare runs on identical input first. Use a new input only when testing a real backfill. Changes to either digest should be explained.
5. Repeat the controlled replay against the intended SIEM backend. Confirm its query schedule, timestamp source, grouping and suppression settings. Attach fresh reviewed results.
6. Keep unresolved telemetry failures and backend disagreements visible in the release gate.

## CI and maintenance

The workflow runs with read-only repository contents and no application secrets. It tests multiple Python versions, the Windows launcher, an isolated Docker Compose stack, report generation and Chromium interactions. Dependency versions are constrained. Review upstream security advisories and update package constraints and pinned actions with a full CI run. Do not upload private replay evidence to public workflow artifacts.

For rollback, preserve the current sanitized evidence, stop the service and use the previously validated commit in a clean directory. Start with a separate database. Verify the baseline, a deliberate failure and a recovery before resuming comparisons. Avoid running a different version against your only copy of stored evidence.
