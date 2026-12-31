# Security and data handling

Run on a trusted single-user workstation. Use sanitized exports or the bundled synthetic lab. Keep production credentials, raw logs, identifiable information, secrets and customer data out of the project.

## Exposure

The host launcher binds IPv4 loopback. Compose exposes port 8765 on IPv4 loopback and drops container capabilities. Other containers on the same network may still reach the service. Host checks, same-origin write checks, a custom request header and static content policy reduce browser exposure. They do not authenticate local users. Do not expose this API to a LAN, the internet, a tunnel or a shared proxy.

The API accepts bounded JSON input and uses a server-side rule directory. It does not run uploaded code or accept uploaded rules. Restrict write access to local rule files. The CLI accepts local files and output paths from its operator. Use trusted files and an isolated destination.

## Retention

SQLite keeps at most 50 dashboard runs. It stores case IDs, timestamps, rule definitions, input digests, counts and decision traces. Raw event maps and record IDs are excluded from stored traces. Case labels, times, selected rule constants and reports can still be sensitive. Digests alone do not establish confidentiality or authenticity.

The database and exported files are unencrypted. Use private storage and appropriate filesystem permissions. Deleted rows may survive in journals, backups or filesystem snapshots. CLI runs persist only when output is requested. Converted JSON retains the sanitized comparison fields. Never commit real exports, history, reports or a generated HTML bundle based on private inputs.

## Optional model

The default path has no model calls. Setting TMA_MODEL enables an explicit summary request to a fixed loopback endpoint. The application sends aggregate counts and built-in reason descriptions. It does not submit user event values or give the model tools. Check your own Ollama deployment, model origin, outbound settings and logging. Do not select cloud-routed models. Treat output as unverified text. It cannot modify rules or change the gate.

## Reporting

Use GitHub private vulnerability reporting if enabled, or contact the repository owner privately through the profile. Include the version, affected component and a minimal synthetic reproduction. Keep credentials and sensitive logs out of public issues.
