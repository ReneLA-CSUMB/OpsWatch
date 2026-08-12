from datetime import datetime

from core.incident import Incident
from core.incident_manager import IncidentManager


def make_incident(
    *,
    incident_type="resource",
    metric="cpu_percent",
    observed_value=90.0,
    threshold=80.0,
    severity="high",
    hostname="TestHost",
    incident_id=None
):
    """Create a predictable Incident for lifecycle tests."""

    kwargs = {
        "incident_type": incident_type,
        "metric": metric,
        "observed_value": observed_value,
        "threshold": threshold,
        "severity": severity,
        "hostname": hostname
    }

    if incident_id is not None:
        kwargs["incident_id"] = incident_id

    return Incident(**kwargs)


def test_new_incident_is_opened():
    manager = IncidentManager()

    incident = make_incident()

    result = manager.process_incidents(
        [incident]
    )

    assert result["opened"] == [incident]
    assert result["active"] == []
    assert result["resolved"] == []

    assert incident.status == "open"
    assert incident.occurrence_count == 1

    key = (
        incident.hostname,
        incident.incident_type,
        incident.metric
    )

    assert manager.active_incidents[key] is incident


def test_repeated_incident_becomes_active_and_updates():
    manager = IncidentManager()

    original = make_incident(
        observed_value=90.0
    )

    manager.process_incidents(
        [original]
    )

    original_id = original.incident_id
    original_last_updated = original.last_updated

    repeated = make_incident(
        observed_value=95.0
    )

    result = manager.process_incidents(
        [repeated]
    )

    assert result["opened"] == []
    assert result["active"] == [original]
    assert result["resolved"] == []

    assert original.incident_id == original_id
    assert original.observed_value == 95.0
    assert original.occurrence_count == 2
    assert original.last_updated >= original_last_updated


def test_incident_resolves_when_condition_disappears():
    manager = IncidentManager()

    incident = make_incident()

    manager.process_incidents(
        [incident]
    )

    result = manager.process_incidents(
        []
    )

    assert result["opened"] == []
    assert result["active"] == []
    assert result["resolved"] == [incident]

    assert incident.status == "resolved"
    assert incident.resolved_at is not None
    assert incident.last_updated == incident.resolved_at
    assert manager.active_incidents == {}


def test_resolve_preserves_last_abnormal_observed_value():
    manager = IncidentManager()

    incident = make_incident(
        observed_value=93.5
    )

    manager.process_incidents(
        [incident]
    )

    manager.process_incidents(
        []
    )

    assert incident.status == "resolved"
    assert incident.observed_value == 93.5


def test_multiple_metrics_are_separate_incidents():
    manager = IncidentManager()

    cpu = make_incident(
        metric="cpu_percent",
        observed_value=91.0
    )

    memory = make_incident(
        metric="memory_percent",
        observed_value=99.5,
        threshold=99.0
    )

    result = manager.process_incidents(
        [cpu, memory]
    )

    assert result["opened"] == [
        cpu,
        memory
    ]

    assert len(
        manager.active_incidents
    ) == 2


def test_same_metric_on_different_hosts_is_separate():
    manager = IncidentManager()

    first_host = make_incident(
        hostname="Host-A"
    )

    second_host = make_incident(
        hostname="Host-B"
    )

    result = manager.process_incidents(
        [
            first_host,
            second_host
        ]
    )

    assert result["opened"] == [
        first_host,
        second_host
    ]

    assert len(
        manager.active_incidents
    ) == 2


def test_same_host_and_metric_with_different_types_is_separate():
    manager = IncidentManager()

    first = make_incident(
        incident_type="resource",
        metric="custom_metric"
    )

    second = make_incident(
        incident_type="service",
        metric="custom_metric"
    )

    result = manager.process_incidents(
        [
            first,
            second
        ]
    )

    assert result["opened"] == [
        first,
        second
    ]

    assert len(
        manager.active_incidents
    ) == 2


def test_existing_incident_is_restored_and_reused():
    restored = make_incident(
        incident_id="restored-incident-001"
    )

    restored.occurrence_count = 4

    manager = IncidentManager(
        existing_incidents=[restored]
    )

    detected = make_incident(
        observed_value=97.0
    )

    result = manager.process_incidents(
        [detected]
    )

    assert result["opened"] == []
    assert result["active"] == [restored]
    assert result["resolved"] == []

    assert (
        restored.incident_id
        == "restored-incident-001"
    )
    assert restored.occurrence_count == 5
    assert restored.observed_value == 97.0


def test_existing_incident_resolves_if_not_detected():
    restored = make_incident(
        incident_id="restored-incident-002"
    )

    manager = IncidentManager(
        existing_incidents=[restored]
    )

    result = manager.process_incidents(
        []
    )

    assert result["resolved"] == [
        restored
    ]
    assert restored.status == "resolved"
    assert manager.active_incidents == {}


def test_incident_to_dict_contains_lifecycle_fields():
    incident = make_incident(
        incident_id="dict-test-001"
    )

    incident.update(
        94.0
    )

    incident.resolve()

    data = incident.to_dict()

    assert data["incident_id"] == (
        "dict-test-001"
    )
    assert data["hostname"] == (
        "TestHost"
    )
    assert data["metric"] == (
        "cpu_percent"
    )
    assert data["observed_value"] == 94.0
    assert data["status"] == "resolved"
    assert data["occurrence_count"] == 2

    assert isinstance(
        data["timestamp"],
        str
    )
    assert isinstance(
        data["last_updated"],
        str
    )
    assert isinstance(
        data["resolved_at"],
        str
    )

    # Verify the serialized timestamps are valid ISO values.
    datetime.fromisoformat(
        data["timestamp"]
    )
    datetime.fromisoformat(
        data["last_updated"]
    )
    datetime.fromisoformat(
        data["resolved_at"]
    )
