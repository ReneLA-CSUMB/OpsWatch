# OpsWatch

OpsWatch is a Python-based IT monitoring and incident-response project that detects system and service problems, tracks incidents through their lifecycle, stores operational history in SQLite, performs safe allowlisted remediation, sends email notifications, generates PDF reports, exposes a REST API, and can provide on-demand Claude-assisted incident analysis.

## Features

- CPU, memory, and disk monitoring
- Process availability monitoring
- DNS resolution checks
- TCP reachability checks
- Incremental log monitoring
- Incident lifecycle tracking:
  - Opened
  - Active
  - Resolved
- Incident deduplication by host, incident type, and metric
- SQLite persistence for:
  - Incidents
  - Incident events
  - Log positions
  - Remediation attempts
  - Claude analyses
- Restoration of open incidents after restart
- Safe allowlisted automatic remediation
- Retry cooldowns and maximum-attempt handling
- Email notifications through SMTP
- PDF operational incident reports
- FastAPI REST API
- On-demand Claude incident analysis
- Claude analysis persistence and cache reuse
- Automated pytest suite with 152 tests

## Project Structure

```text
OpsWatch/
├── core/
│   ├── __init__.py
│   ├── incident.py
│   ├── incident_manager.py
│   └── monitor.py
├── data/
│   ├── __init__.py
│   └── database.py
├── demos/
│   ├── demo_app.py
│   ├── demo_service.py
│   └── query_demo.py
├── reporting/
│   ├── __init__.py
│   └── report_generator.py
├── services/
│   ├── __init__.py
│   ├── email_notifier.py
│   ├── incident_analyzer.py
│   ├── log_monitor.py
│   └── remediation.py
├── tests/
│   ├── test_api.py
│   ├── test_database.py
│   ├── test_email_notifier.py
│   ├── test_incident_analyzer.py
│   ├── test_incident_manager.py
│   ├── test_log_monitor.py
│   ├── test_main.py
│   ├── test_monitor.py
│   ├── test_remediation.py
│   └── test_report_generator.py
├── api.py
├── config.py
├── logger.py
├── main.py
├── requirements.txt
├── requirements-dev.txt
├── .env.example
└── .gitignore
```

Runtime files such as `opswatch.db`, logs, generated PDF reports, virtual environments, and secret-bearing `.env` files should not be committed.

## Requirements

- Python 3.14+
- Windows is the primary tested environment
- Internet access for configured DNS/network checks
- Optional:
  - Gmail or another SMTP account for email notifications
  - Anthropic API access for Claude incident analysis

Install runtime dependencies:

```powershell
python -m pip install -r requirements.txt
```

For development and automated testing:

```powershell
python -m pip install -r requirements-dev.txt
```

## Configuration

OpsWatch uses defaults from `config.py` and supports environment-variable overrides for many operational settings.

Important defaults include:

```text
CPU threshold:        80%
Memory threshold:     99%
Disk threshold:       85%
Check interval:       10 seconds
Network timeout:      3 seconds
Remediation retries:  Enabled
Maximum attempts:     3
Retry interval:       30 seconds
Claude analysis:      Enabled
```

See `.env.example` for the supported environment variables.

### Required Secrets

Secrets are intentionally not stored in source code.

For Claude analysis:

```powershell
$env:ANTHROPIC_API_KEY="your-api-key"
```

For SMTP email notifications:

```powershell
$env:OPSWATCH_EMAIL_PASSWORD="your-app-password"
```

Email sender and recipient addresses can also be provided through environment variables:

```powershell
$env:OPSWATCH_EMAIL_SENDER="sender@example.com"
$env:OPSWATCH_EMAIL_RECIPIENTS="recipient@example.com"
```

Do not commit real API keys, passwords, or secret-bearing `.env` files.

## Running OpsWatch

From the project root:

```powershell
python main.py
```

OpsWatch continuously collects system metrics, detects configured abnormal conditions, updates incident state, persists events, and performs configured notification/remediation actions.

Stop it with:

```text
Ctrl+C
```

## Monitoring Behavior

### Resource Monitoring

OpsWatch creates incidents when configured thresholds are met or exceeded for:

- CPU
- Memory
- Disk usage

### Process Monitoring

Configured processes can be detected by executable name, Python script path, or Python module invocation.

Example:

```text
python demos/demo_service.py
```

or:

```text
python -m demos.demo_service
```

### DNS Monitoring

Configured hostnames are checked for successful DNS resolution.

### TCP Monitoring

Configured host/port pairs are checked using TCP connection attempts.

### Log Monitoring

OpsWatch only processes log content added since the last saved file position.

On the first monitoring pass, an existing log file is treated as historical baseline data. Existing errors do not immediately generate incidents.

Log read positions are persisted in SQLite so monitoring can resume after restart.

If a log file is cleared or rotated and becomes smaller than its saved position, OpsWatch resumes reading from the beginning of the new file.

## Incident Lifecycle

Each incident is identified by:

```text
(hostname, incident_type, metric)
```

This prevents duplicate incidents for the same continuing condition while allowing separate incidents for different metrics or hosts.

Lifecycle behavior:

```text
New abnormal condition
        ↓
      OPENED
        ↓
Condition still abnormal
        ↓
      ACTIVE
        ↓
Condition returns to normal
        ↓
     RESOLVED
```

Repeated ACTIVE checks update the existing incident and increment its occurrence count rather than creating new incident IDs.

Open incidents are restored from SQLite when OpsWatch restarts.

## Automatic Remediation

Automatic remediation is restricted to explicitly configured allowlisted incident metrics.

Example configuration:

```python
REMEDIATION_ACTIONS = {
    "process:demo_service.py": {
        "enabled": True,
        "command": [
            "python",
            "demos/demo_service.py",
        ],
    },
}
```

Security behavior:

- Incident data does not build arbitrary shell commands.
- Only configured actions may run.
- Commands are executed with `shell=False`.
- A configured `python` executable is replaced with the Python interpreter currently running OpsWatch.

A successful remediation result means the command was successfully launched. It does **not** mean the monitored service has recovered.

Recovery is confirmed only by a later monitoring cycle that observes a healthy state.

### Retry Behavior

```text
OPENED
  ↓
Attempt 1
  ↓
ACTIVE after cooldown
  ↓
Attempt 2
  ↓
ACTIVE after cooldown
  ↓
Attempt 3
  ↓
Still ACTIVE
  ↓
Remediation exhausted
```

Remediation attempt history is stored in SQLite and survives application restarts.

## Email Notifications

OpsWatch can send notifications for:

- Incident opened
- Incident resolved
- Remediation recovery
- Remediation exhaustion/failure

SMTP errors are returned as structured results rather than crashing the monitoring process.

## PDF Reports

Generate an operational report with:

```powershell
python -m reporting.report_generator
```

Reports include:

- System summary
- Incident breakdown
- Resolution statistics
- Incident details
- Compressed event timelines
- Remediation summaries
- Individual remediation attempts

Generated reports are stored in the `reports/` directory by default.

## REST API

Start the API server with:

```powershell
python -m uvicorn api:app --reload
```

FastAPI interactive documentation is available at:

```text
http://127.0.0.1:8000/docs
```

### Incident Endpoints

```text
GET /                         API information
GET /health                   API health check

GET /incidents                All incidents
GET /incidents/open           Open incidents
GET /incidents/resolved       Resolved incidents
GET /incidents/recent         Recent incidents
GET /incidents/host/{host}    Incidents for a host

GET /incidents/{id}           Incident detail and history
GET /incidents/{id}/events    Incident event timeline
```

### Claude Analysis Endpoints

```text
GET  /incidents/{id}/analysis
POST /incidents/{id}/analyze
```

To deliberately bypass the saved analysis cache:

```text
POST /incidents/{id}/analyze?force_refresh=true
```

The GET endpoint only reads saved SQLite data and never contacts Claude.

## Claude Incident Analysis

Claude analysis is performed on demand rather than automatically during the monitoring loop.

This prevents unnecessary paid API requests and keeps AI outside the remediation execution path.

Claude receives structured incident context including:

- Incident state
- Event history
- Remediation history
- Operating-system context
- Existing OpsWatch capabilities

Claude is instructed to distinguish evidence from possible causes and not to claim a confirmed root cause unless the supplied evidence proves it.

AI recommendations are analysis-only. Claude cannot execute remediation commands.

### Analysis Cache

Saved analyses are matched using:

- Incident ID
- Claude model
- Incident `last_updated`

If all three match, OpsWatch can return the stored result instead of making another Claude request.

If the incident changes, the previous analysis becomes stale for cache purposes.

## Automated Tests

Run the complete test suite with:

```powershell
python -m pytest -v
```

Current automated coverage:

```text
Incident analyzer       8
Database                8
API                    19
Incident lifecycle     10
Monitoring             18
Log monitoring         11
Remediation            22
Main orchestration     16
Email notifications    20
PDF reporting          20
--------------------------
Total                 152
```

The automated tests mock external services and machine-specific state where appropriate. They do not intentionally:

- call the real Claude API
- send real email
- launch real remediation processes
- depend on actual CPU usage
- depend on live DNS/network availability
- modify the production OpsWatch database

## Database

OpsWatch uses SQLite for local persistence.

Primary stored data includes:

- Incidents
- Incident lifecycle events
- Log file positions
- Remediation attempts
- Claude incident analyses

The database file is generated at runtime and should not be committed.

## Design Goals

OpsWatch was built around several operational principles:

- Preserve incident history across restarts.
- Avoid duplicate incidents for continuing conditions.
- Keep remediation explicitly allowlisted.
- Separate command-launch success from actual health recovery.
- Keep AI analysis outside the execution path.
- Avoid repeated paid AI calls through state-aware caching.
- Preserve enough event history for troubleshooting and reporting.
- Make the system observable through logs, email, PDF reports, SQLite, and a REST API.

## Future Improvements

Possible future additions include:

- Web dashboard
- Additional remediation action types
- More monitoring plugins
- Authentication for the REST API
- Docker/container deployment
- Additional report visualizations
- CI-based automated test execution

## License

No license has been selected yet.
