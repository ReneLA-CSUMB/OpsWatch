from datetime import datetime, timedelta
import sqlite3

import pytest

import data.database as database
from core.incident import Incident


INCIDENT_ID = "database-test-incident-001"


@pytest.fixture
def temporary_database(
    tmp_path,
    monkeypatch
):
    """
    Redirect all database operations to a temporary SQLite file.

    This keeps the automated tests completely separate from the
    real opswatch.db file.
    """

    database_path = (
        tmp_path / "test_opswatch.db"
    )

    monkeypatch.setattr(
        database,
        "DATABASE_FILE",
        str(database_path)
    )

    database.initialize_database()

    return database_path


@pytest.fixture
def sample_incident(
    temporary_database
):
    """Create and save a representative incident."""

    incident = Incident(
        incident_type="process_missing",
        metric="process:demo_service.py",
        observed_value=0.0,
        threshold=1.0,
        severity="high",
        hostname="TestHost",
        timestamp=datetime(
            2026,
            8,
            11,
            18,
            0,
            0
        ),
        last_updated=datetime(
            2026,
            8,
            11,
            18,
            0,
            0
        ),
        incident_id=INCIDENT_ID
    )

    database.insert_incident(
        incident
    )

    return incident


def sample_analysis(
    summary="Test analysis"
):
    """Return a representative saved Claude analysis."""

    return {
        "summary": summary,
        "likely_causes": [
            {
                "cause": "Example possible cause",
                "confidence": "medium"
            }
        ],
        "evidence": [
            "Example evidence"
        ],
        "remediation_assessment":
            "No remediation conclusion.",
        "recommended_steps": [
            "Review logs."
        ],
        "confidence": "medium",
        "root_cause_confirmed": False,
        "requires_human_attention": True
    }


def test_initialize_database_creates_analysis_table(
    temporary_database
):
    connection = sqlite3.connect(
        temporary_database
    )

    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type = 'table'
          AND name = 'incident_analyses'
        """
    )

    row = cursor.fetchone()
    connection.close()

    assert row is not None
    assert row[0] == "incident_analyses"


def test_existing_incident_storage_still_works(
    sample_incident
):
    stored = database.get_incident_by_id(
        INCIDENT_ID
    )

    assert stored is not None
    assert stored["incident_id"] == INCIDENT_ID
    assert stored["hostname"] == "TestHost"
    assert (
        stored["metric"]
        == "process:demo_service.py"
    )
    assert stored["status"] == "open"


def test_insert_and_read_latest_analysis(
    sample_incident
):
    analysis = sample_analysis()

    analysis_id = (
        database.insert_incident_analysis(
            incident_id=INCIDENT_ID,
            model="claude-test-model",
            request_id="req_test_001",
            analysis=analysis,
            incident_last_updated=(
                sample_incident
                .last_updated
                .isoformat()
            )
        )
    )

    saved = (
        database.get_latest_incident_analysis(
            INCIDENT_ID
        )
    )

    assert analysis_id is not None
    assert saved is not None
    assert saved["analysis_id"] == analysis_id
    assert saved["incident_id"] == INCIDENT_ID
    assert saved["model"] == "claude-test-model"
    assert saved["request_id"] == "req_test_001"
    assert saved["analysis"] == analysis


def test_cached_analysis_matches_same_state_and_model(
    sample_incident
):
    last_updated = (
        sample_incident
        .last_updated
        .isoformat()
    )

    database.insert_incident_analysis(
        incident_id=INCIDENT_ID,
        model="claude-test-model",
        request_id="req_test_002",
        analysis=sample_analysis(),
        incident_last_updated=last_updated
    )

    cached = (
        database.get_cached_incident_analysis(
            incident_id=INCIDENT_ID,
            model="claude-test-model",
            incident_last_updated=last_updated
        )
    )

    assert cached is not None
    assert cached["request_id"] == "req_test_002"


def test_cached_analysis_rejects_stale_incident_state(
    sample_incident
):
    old_last_updated = (
        sample_incident
        .last_updated
        .isoformat()
    )

    database.insert_incident_analysis(
        incident_id=INCIDENT_ID,
        model="claude-test-model",
        request_id="req_old_state",
        analysis=sample_analysis(),
        incident_last_updated=old_last_updated
    )

    newer_last_updated = (
        sample_incident.last_updated
        + timedelta(minutes=1)
    ).isoformat()

    cached = (
        database.get_cached_incident_analysis(
            incident_id=INCIDENT_ID,
            model="claude-test-model",
            incident_last_updated=newer_last_updated
        )
    )

    assert cached is None


def test_cached_analysis_rejects_different_model(
    sample_incident
):
    last_updated = (
        sample_incident
        .last_updated
        .isoformat()
    )

    database.insert_incident_analysis(
        incident_id=INCIDENT_ID,
        model="claude-model-a",
        request_id="req_model_a",
        analysis=sample_analysis(),
        incident_last_updated=last_updated
    )

    cached = (
        database.get_cached_incident_analysis(
            incident_id=INCIDENT_ID,
            model="claude-model-b",
            incident_last_updated=last_updated
        )
    )

    assert cached is None


def test_analysis_history_returns_newest_first(
    sample_incident
):
    last_updated = (
        sample_incident
        .last_updated
        .isoformat()
    )

    first_time = datetime(
        2026,
        8,
        11,
        18,
        1,
        0
    )

    second_time = datetime(
        2026,
        8,
        11,
        18,
        2,
        0
    )

    first_id = (
        database.insert_incident_analysis(
            incident_id=INCIDENT_ID,
            model="claude-test-model",
            request_id="req_first",
            analysis=sample_analysis(
                "First analysis"
            ),
            incident_last_updated=last_updated,
            created_at=first_time
        )
    )

    second_id = (
        database.insert_incident_analysis(
            incident_id=INCIDENT_ID,
            model="claude-test-model",
            request_id="req_second",
            analysis=sample_analysis(
                "Second analysis"
            ),
            incident_last_updated=last_updated,
            created_at=second_time
        )
    )

    analyses = (
        database.get_incident_analyses(
            INCIDENT_ID
        )
    )

    assert len(analyses) == 2
    assert analyses[0]["analysis_id"] == second_id
    assert analyses[1]["analysis_id"] == first_id
    assert (
        analyses[0]["analysis"]["summary"]
        == "Second analysis"
    )


def test_unknown_incident_has_no_analysis(
    temporary_database
):
    assert (
        database.get_latest_incident_analysis(
            "does-not-exist"
        )
        is None
    )
