import importlib
import sys

import pytest
from fastapi.testclient import TestClient

import data.database as database


INCIDENT_ID = "api-test-incident-001"
MISSING_ID = "does-not-exist"


SAMPLE_INCIDENT = {
    "incident_id": INCIDENT_ID,
    "hostname": "TestHost",
    "incident_type": "process_missing",
    "metric": "process:demo_service.py",
    "observed_value": 0.0,
    "threshold": 1.0,
    "severity": "high",
    "status": "resolved",
    "opened_at": "2026-08-11T18:00:00",
    "last_updated": "2026-08-11T18:01:00",
    "resolved_at": "2026-08-11T18:01:00",
    "occurrence_count": 2
}


SAMPLE_EVENTS = [
    {
        "event_id": 1,
        "incident_id": INCIDENT_ID,
        "event_type": "opened",
        "observed_value": 0.0,
        "timestamp": "2026-08-11T18:00:00"
    },
    {
        "event_id": 2,
        "incident_id": INCIDENT_ID,
        "event_type": "resolved",
        "observed_value": 0.0,
        "timestamp": "2026-08-11T18:01:00"
    }
]


SAMPLE_INCIDENT_WITH_EVENTS = {
    **SAMPLE_INCIDENT,
    "events": SAMPLE_EVENTS,
    "remediation_events": []
}


SAMPLE_SAVED_ANALYSIS = {
    "analysis_id": 1,
    "incident_id": INCIDENT_ID,
    "model": "claude-test-model",
    "request_id": "req_saved_001",
    "analysis": {
        "summary": "Saved incident analysis."
    },
    "incident_last_updated": "2026-08-11T18:01:00",
    "created_at": "2026-08-11T18:02:00"
}


@pytest.fixture
def api_module(
    tmp_path,
    monkeypatch
):
    """
    Import the API while OpsWatch points at a temporary database.

    api.py calls initialize_database() during import, so redirecting
    DATABASE_FILE first prevents the automated tests from touching
    the real opswatch.db file.
    """

    temporary_database = (
        tmp_path / "api_test_opswatch.db"
    )

    monkeypatch.setattr(
        database,
        "DATABASE_FILE",
        str(temporary_database)
    )

    sys.modules.pop(
        "api",
        None
    )

    module = importlib.import_module(
        "api"
    )

    return module


@pytest.fixture
def client(api_module):
    """Return a FastAPI test client."""

    return TestClient(
        api_module.app
    )


def install_incident_lookup(
    monkeypatch,
    api_module,
    incident=SAMPLE_INCIDENT
):
    """Mock the basic incident lookup used by several endpoints."""

    monkeypatch.setattr(
        api_module,
        "get_incident_by_id",
        lambda incident_id: (
            incident
            if incident_id == INCIDENT_ID
            else None
        )
    )


def test_root_endpoint(
    client
):
    response = client.get(
        "/"
    )

    assert response.status_code == 200

    body = response.json()

    assert body["service"] == "OpsWatch API"
    assert body["status"] == "running"


def test_health_endpoint(
    client
):
    response = client.get(
        "/health"
    )

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy"
    }


def test_all_incidents_endpoint(
    client,
    api_module,
    monkeypatch
):
    monkeypatch.setattr(
        api_module,
        "get_all_incidents",
        lambda: [SAMPLE_INCIDENT]
    )

    response = client.get(
        "/incidents"
    )

    assert response.status_code == 200
    assert response.json() == [
        SAMPLE_INCIDENT
    ]


def test_open_incidents_endpoint(
    client,
    api_module,
    monkeypatch
):
    open_incident = {
        **SAMPLE_INCIDENT,
        "status": "open",
        "resolved_at": None
    }

    monkeypatch.setattr(
        api_module,
        "get_open_incidents",
        lambda: [open_incident]
    )

    response = client.get(
        "/incidents/open"
    )

    assert response.status_code == 200
    assert response.json() == [
        open_incident
    ]


def test_resolved_incidents_endpoint(
    client,
    api_module,
    monkeypatch
):
    monkeypatch.setattr(
        api_module,
        "get_resolved_incidents",
        lambda: [SAMPLE_INCIDENT]
    )

    response = client.get(
        "/incidents/resolved"
    )

    assert response.status_code == 200
    assert response.json() == [
        SAMPLE_INCIDENT
    ]


def test_recent_incidents_forwards_limit(
    client,
    api_module,
    monkeypatch
):
    received = {}

    def fake_recent(limit):
        received["limit"] = limit
        return [SAMPLE_INCIDENT]

    monkeypatch.setattr(
        api_module,
        "get_recent_incidents",
        fake_recent
    )

    response = client.get(
        "/incidents/recent?limit=12"
    )

    assert response.status_code == 200
    assert received["limit"] == 12


def test_recent_incidents_rejects_invalid_limit(
    client
):
    response = client.get(
        "/incidents/recent?limit=0"
    )

    assert response.status_code == 422


def test_incidents_by_hostname_endpoint(
    client,
    api_module,
    monkeypatch
):
    monkeypatch.setattr(
        api_module,
        "get_incidents_by_hostname",
        lambda hostname: (
            [SAMPLE_INCIDENT]
            if hostname == "TestHost"
            else []
        )
    )

    response = client.get(
        "/incidents/host/TestHost"
    )

    assert response.status_code == 200
    assert response.json() == [
        SAMPLE_INCIDENT
    ]


def test_incident_events_endpoint(
    client,
    api_module,
    monkeypatch
):
    install_incident_lookup(
        monkeypatch,
        api_module
    )

    monkeypatch.setattr(
        api_module,
        "get_incident_events",
        lambda incident_id: SAMPLE_EVENTS
    )

    response = client.get(
        f"/incidents/{INCIDENT_ID}/events"
    )

    assert response.status_code == 200
    assert response.json() == SAMPLE_EVENTS


def test_incident_events_returns_404_for_missing_incident(
    client,
    api_module,
    monkeypatch
):
    install_incident_lookup(
        monkeypatch,
        api_module
    )

    response = client.get(
        f"/incidents/{MISSING_ID}/events"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == (
        "Incident not found"
    )


def test_incident_detail_endpoint(
    client,
    api_module,
    monkeypatch
):
    monkeypatch.setattr(
        api_module,
        "get_incident_with_events",
        lambda incident_id: (
            SAMPLE_INCIDENT_WITH_EVENTS
            if incident_id == INCIDENT_ID
            else None
        )
    )

    response = client.get(
        f"/incidents/{INCIDENT_ID}"
    )

    assert response.status_code == 200
    assert (
        response.json()
        == SAMPLE_INCIDENT_WITH_EVENTS
    )


def test_incident_detail_returns_404(
    client,
    api_module,
    monkeypatch
):
    monkeypatch.setattr(
        api_module,
        "get_incident_with_events",
        lambda incident_id: None
    )

    response = client.get(
        f"/incidents/{MISSING_ID}"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == (
        "Incident not found"
    )


def test_get_saved_analysis_endpoint(
    client,
    api_module,
    monkeypatch
):
    install_incident_lookup(
        monkeypatch,
        api_module
    )

    monkeypatch.setattr(
        api_module,
        "get_latest_incident_analysis",
        lambda incident_id: (
            SAMPLE_SAVED_ANALYSIS
        )
    )

    response = client.get(
        f"/incidents/{INCIDENT_ID}/analysis"
    )

    assert response.status_code == 200
    assert (
        response.json()
        == SAMPLE_SAVED_ANALYSIS
    )


def test_get_saved_analysis_returns_404_when_none_exists(
    client,
    api_module,
    monkeypatch
):
    install_incident_lookup(
        monkeypatch,
        api_module
    )

    monkeypatch.setattr(
        api_module,
        "get_latest_incident_analysis",
        lambda incident_id: None
    )

    response = client.get(
        f"/incidents/{INCIDENT_ID}/analysis"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == (
        "No saved analysis found for this incident"
    )


def test_get_saved_analysis_returns_404_for_missing_incident(
    client,
    api_module,
    monkeypatch
):
    install_incident_lookup(
        monkeypatch,
        api_module
    )

    response = client.get(
        f"/incidents/{MISSING_ID}/analysis"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == (
        "Incident not found"
    )


def test_post_analyze_endpoint_returns_result(
    client,
    api_module,
    monkeypatch
):
    install_incident_lookup(
        monkeypatch,
        api_module
    )

    expected = {
        "success": True,
        "incident_id": INCIDENT_ID,
        "analysis_id": 2,
        "model": "claude-test-model",
        "request_id": "req_new_001",
        "analysis": {
            "summary": "New analysis."
        },
        "saved": True,
        "cached": False,
        "details": (
            "Incident analysis completed "
            "and was saved successfully."
        )
    }

    received = {}

    def fake_analyze(
        incident_id,
        force_refresh=False
    ):
        received["incident_id"] = (
            incident_id
        )
        received["force_refresh"] = (
            force_refresh
        )

        return expected

    monkeypatch.setattr(
        api_module,
        "analyze_incident",
        fake_analyze
    )

    response = client.post(
        f"/incidents/{INCIDENT_ID}/analyze"
    )

    assert response.status_code == 200
    assert response.json() == expected
    assert (
        received["incident_id"]
        == INCIDENT_ID
    )
    assert (
        received["force_refresh"]
        is False
    )


def test_post_analyze_forwards_force_refresh(
    client,
    api_module,
    monkeypatch
):
    install_incident_lookup(
        monkeypatch,
        api_module
    )

    received = {}

    def fake_analyze(
        incident_id,
        force_refresh=False
    ):
        received["force_refresh"] = (
            force_refresh
        )

        return {
            "success": True,
            "incident_id": incident_id,
            "analysis": {
                "summary": "Forced analysis."
            },
            "saved": True,
            "cached": False
        }

    monkeypatch.setattr(
        api_module,
        "analyze_incident",
        fake_analyze
    )

    response = client.post(
        (
            f"/incidents/{INCIDENT_ID}/analyze"
            "?force_refresh=true"
        )
    )

    assert response.status_code == 200
    assert (
        received["force_refresh"]
        is True
    )


def test_post_analyze_returns_404_for_missing_incident(
    client,
    api_module,
    monkeypatch
):
    install_incident_lookup(
        monkeypatch,
        api_module
    )

    def fail_if_called(*args, **kwargs):
        raise AssertionError(
            "Analyzer must not run for a missing incident."
        )

    monkeypatch.setattr(
        api_module,
        "analyze_incident",
        fail_if_called
    )

    response = client.post(
        f"/incidents/{MISSING_ID}/analyze"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == (
        "Incident not found"
    )


def test_post_analyze_returns_503_when_analysis_fails(
    client,
    api_module,
    monkeypatch
):
    install_incident_lookup(
        monkeypatch,
        api_module
    )

    monkeypatch.setattr(
        api_module,
        "analyze_incident",
        lambda incident_id, force_refresh=False: {
            "success": False,
            "incident_id": incident_id,
            "analysis": None,
            "saved": False,
            "cached": False,
            "details": "Claude analysis failed."
        }
    )

    response = client.post(
        f"/incidents/{INCIDENT_ID}/analyze"
    )

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Claude analysis failed."
    )
