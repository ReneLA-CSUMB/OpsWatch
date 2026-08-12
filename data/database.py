import json
import sqlite3
from datetime import datetime

from core.incident import Incident


DATABASE_FILE = "opswatch.db"


def get_connection():
    """Create and return a connection to the OpsWatch database."""

    connection = sqlite3.connect(DATABASE_FILE)

    # Allow rows to be accessed using column names.
    connection.row_factory = sqlite3.Row

    # Enforce foreign key relationships.
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def initialize_database():
    """Create the OpsWatch database tables if they do not already exist."""

    connection = get_connection()
    cursor = connection.cursor()

    # Main incident table
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            incident_type TEXT NOT NULL,
            metric TEXT NOT NULL,
            observed_value REAL NOT NULL,
            threshold REAL NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            opened_at TEXT NOT NULL,
            last_updated TEXT NOT NULL,
            resolved_at TEXT,
            occurrence_count INTEGER NOT NULL
        )
        """
    )

    # Event history for each incident
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS incident_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            observed_value REAL,
            timestamp TEXT NOT NULL,
            FOREIGN KEY (incident_id)
                REFERENCES incidents (incident_id)
        )
        """
    )


    # Persist the last-read position for each monitored log file.
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS log_positions (
            log_file TEXT PRIMARY KEY,
            position INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )


    # History of automated remediation attempts.
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS remediation_events (
            remediation_id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            action TEXT,
            success INTEGER NOT NULL,
            process_id INTEGER,
            details TEXT,
            attempted_at TEXT NOT NULL,
            FOREIGN KEY (incident_id)
                REFERENCES incidents (incident_id)
        )
        """
    )

    # Claude-generated incident analyses.
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS incident_analyses (
            analysis_id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            model TEXT NOT NULL,
            request_id TEXT,
            analysis_json TEXT NOT NULL,
            incident_last_updated TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (incident_id)
                REFERENCES incidents (incident_id)
        )
        """
    )

    # Indexes make common searches faster as the database grows.
    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_incidents_status
        ON incidents (status)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_incidents_hostname
        ON incidents (hostname)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_incident_events_incident
        ON incident_events (incident_id)
        """
    )


    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_remediation_events_incident
        ON remediation_events (incident_id)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_incident_analyses_incident
        ON incident_analyses (
            incident_id,
            created_at
        )
        """
    )

    connection.commit()
    connection.close()


def insert_incident(incident):
    """Insert a newly opened incident into the database."""

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO incidents (
            incident_id,
            hostname,
            incident_type,
            metric,
            observed_value,
            threshold,
            severity,
            status,
            opened_at,
            last_updated,
            resolved_at,
            occurrence_count
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            incident.incident_id,
            incident.hostname,
            incident.incident_type,
            incident.metric,
            incident.observed_value,
            incident.threshold,
            incident.severity,
            incident.status,
            incident.timestamp.isoformat(),
            incident.last_updated.isoformat(),
            None,
            incident.occurrence_count
        )
    )

    connection.commit()
    connection.close()


def update_incident(incident):
    """Update an existing incident in the database."""

    connection = get_connection()
    cursor = connection.cursor()

    resolved_at = None

    if incident.resolved_at is not None:
        resolved_at = incident.resolved_at.isoformat()

    cursor.execute(
        """
        UPDATE incidents
        SET
            observed_value = ?,
            status = ?,
            last_updated = ?,
            resolved_at = ?,
            occurrence_count = ?
        WHERE incident_id = ?
        """,
        (
            incident.observed_value,
            incident.status,
            incident.last_updated.isoformat(),
            resolved_at,
            incident.occurrence_count,
            incident.incident_id
        )
    )

    connection.commit()
    connection.close()


def insert_incident_event(
    incident,
    event_type,
    timestamp=None
):
    """Record an event in an incident's history."""

    connection = get_connection()
    cursor = connection.cursor()

    if timestamp is None:
        timestamp = datetime.now()

    cursor.execute(
        """
        INSERT INTO incident_events (
            incident_id,
            event_type,
            observed_value,
            timestamp
        )
        VALUES (?, ?, ?, ?)
        """,
        (
            incident.incident_id,
            event_type,
            incident.observed_value,
            timestamp.isoformat()
        )
    )

    connection.commit()
    connection.close()


def load_open_incidents():
    """
    Load unresolved incidents as Incident objects.

    This function is used by OpsWatch at startup so existing
    incidents can continue across program restarts.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM incidents
        WHERE status = 'open'
        ORDER BY opened_at
        """
    )

    rows = cursor.fetchall()
    connection.close()

    incidents = []

    for row in rows:

        resolved_at = None

        if row["resolved_at"] is not None:
            resolved_at = datetime.fromisoformat(
                row["resolved_at"]
            )

        incident = Incident(
            incident_type=row["incident_type"],
            metric=row["metric"],
            observed_value=row["observed_value"],
            threshold=row["threshold"],
            severity=row["severity"],
            hostname=row["hostname"],
            status=row["status"],
            timestamp=datetime.fromisoformat(
                row["opened_at"]
            ),
            last_updated=datetime.fromisoformat(
                row["last_updated"]
            ),
            resolved_at=resolved_at,
            occurrence_count=row["occurrence_count"],
            incident_id=row["incident_id"]
        )

        incidents.append(incident)

    return incidents


# ---------------------------------------------------------
# Log Position Persistence Functions
# ---------------------------------------------------------

def get_log_position(log_file):
    """Return the saved read position for a log file, or None."""

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT position
        FROM log_positions
        WHERE log_file = ?
        """,
        (log_file,)
    )

    row = cursor.fetchone()
    connection.close()

    if row is None:
        return None

    return row["position"]


def set_log_position(log_file, position):
    """Save the last-read position for a monitored log file."""

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO log_positions (
            log_file,
            position,
            updated_at
        )
        VALUES (?, ?, ?)
        ON CONFLICT(log_file)
        DO UPDATE SET
            position = excluded.position,
            updated_at = excluded.updated_at
        """,
        (
            log_file,
            int(position),
            datetime.now().isoformat()
        )
    )

    connection.commit()
    connection.close()


# ---------------------------------------------------------
# Remediation Persistence Functions
# ---------------------------------------------------------

def insert_remediation_event(
    remediation_result,
    timestamp=None
):
    """
    Record an automated remediation attempt.

    remediation_result is the structured dictionary returned
    by remediation.remediate_incident().
    """

    if not remediation_result.get("attempted", False):
        return None

    connection = get_connection()
    cursor = connection.cursor()

    if timestamp is None:
        timestamp = datetime.now()

    action = remediation_result.get("action")

    if isinstance(action, list):
        action = " ".join(action)

    cursor.execute(
        """
        INSERT INTO remediation_events (
            incident_id,
            action,
            success,
            process_id,
            details,
            attempted_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            remediation_result["incident_id"],
            action,
            int(remediation_result.get("success", False)),
            remediation_result.get("process_id"),
            remediation_result.get("details"),
            timestamp.isoformat()
        )
    )

    remediation_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return remediation_id


def get_remediation_events(incident_id):
    """Return remediation attempts for an incident."""

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM remediation_events
        WHERE incident_id = ?
        ORDER BY attempted_at, remediation_id
        """,
        (incident_id,)
    )

    rows = cursor.fetchall()
    connection.close()

    return [dict(row) for row in rows]


# ---------------------------------------------------------
# Incident Analysis Persistence Functions
# ---------------------------------------------------------

def insert_incident_analysis(
    incident_id,
    model,
    request_id,
    analysis,
    incident_last_updated,
    created_at=None
):
    """
    Save one Claude incident analysis.

    analysis should be a dictionary containing the structured
    analysis returned by incident_analyzer.py.
    """

    if created_at is None:
        created_at = datetime.now()

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO incident_analyses (
            incident_id,
            model,
            request_id,
            analysis_json,
            incident_last_updated,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            incident_id,
            model,
            request_id,
            json.dumps(analysis),
            incident_last_updated,
            created_at.isoformat()
        )
    )

    analysis_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return analysis_id


def get_cached_incident_analysis(
    incident_id,
    model,
    incident_last_updated
):
    """
    Return the newest saved analysis for the same incident state
    and Claude model.

    Returning only a matching incident_last_updated value prevents
    OpsWatch from reusing an analysis after the incident changes.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM incident_analyses
        WHERE incident_id = ?
          AND model = ?
          AND incident_last_updated = ?
        ORDER BY created_at DESC, analysis_id DESC
        LIMIT 1
        """,
        (
            incident_id,
            model,
            incident_last_updated
        )
    )

    row = cursor.fetchone()
    connection.close()

    if row is None:
        return None

    result = dict(row)
    result["analysis"] = json.loads(
        result.pop("analysis_json")
    )

    return result


def get_latest_incident_analysis(
    incident_id
):
    """
    Return the newest saved analysis for an incident,
    regardless of model or incident state.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM incident_analyses
        WHERE incident_id = ?
        ORDER BY created_at DESC, analysis_id DESC
        LIMIT 1
        """,
        (incident_id,)
    )

    row = cursor.fetchone()
    connection.close()

    if row is None:
        return None

    result = dict(row)
    result["analysis"] = json.loads(
        result.pop("analysis_json")
    )

    return result


def get_incident_analyses(
    incident_id
):
    """
    Return all saved analyses for an incident,
    newest first.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM incident_analyses
        WHERE incident_id = ?
        ORDER BY created_at DESC, analysis_id DESC
        """,
        (incident_id,)
    )

    rows = cursor.fetchall()
    connection.close()

    analyses = []

    for row in rows:
        result = dict(row)
        result["analysis"] = json.loads(
            result.pop("analysis_json")
        )
        analyses.append(result)

    return analyses


# ---------------------------------------------------------
# Query / Retrieval Functions
# ---------------------------------------------------------

def get_all_incidents():
    """Return all incidents as dictionaries."""

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM incidents
        ORDER BY opened_at DESC
        """
    )

    rows = cursor.fetchall()
    connection.close()

    return [dict(row) for row in rows]


def get_incident_by_id(incident_id):
    """Return one incident by its ID."""

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM incidents
        WHERE incident_id = ?
        """,
        (incident_id,)
    )

    row = cursor.fetchone()
    connection.close()

    if row is None:
        return None

    return dict(row)


def get_incidents_by_status(status):
    """Return incidents matching a particular status."""

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM incidents
        WHERE status = ?
        ORDER BY opened_at DESC
        """,
        (status,)
    )

    rows = cursor.fetchall()
    connection.close()

    return [dict(row) for row in rows]


def get_open_incidents():
    """Return all currently open incidents."""

    return get_incidents_by_status("open")


def get_resolved_incidents():
    """Return all resolved incidents."""

    return get_incidents_by_status("resolved")


def get_recent_incidents(limit=5):
    """Return the most recently opened incidents."""

    if limit < 1:
        raise ValueError("limit must be at least 1")

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM incidents
        ORDER BY opened_at DESC
        LIMIT ?
        """,
        (limit,)
    )

    rows = cursor.fetchall()
    connection.close()

    return [dict(row) for row in rows]


def get_incidents_by_hostname(hostname):
    """Return all incidents belonging to a hostname."""

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM incidents
        WHERE hostname = ?
        ORDER BY opened_at DESC
        """,
        (hostname,)
    )

    rows = cursor.fetchall()
    connection.close()

    return [dict(row) for row in rows]


def get_incident_events(incident_id):
    """Return the complete event timeline for an incident."""

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM incident_events
        WHERE incident_id = ?
        ORDER BY timestamp, event_id
        """,
        (incident_id,)
    )

    rows = cursor.fetchall()
    connection.close()

    return [dict(row) for row in rows]


def get_incident_with_events(incident_id):
    """
    Return an incident and its complete event history.

    This structure will be useful later for the REST API,
    reports, and Claude incident analysis.
    """

    incident = get_incident_by_id(incident_id)

    if incident is None:
        return None

    incident["events"] = get_incident_events(
        incident_id
    )

    incident["remediation_events"] = (
        get_remediation_events(
            incident_id
        )
    )

    return incident
