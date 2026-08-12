from datetime import datetime, timedelta

from core.incident import Incident
import main as opswatch_main


INCIDENT_ID = "main-test-incident-001"
METRIC = "process:demo_service.py"


def make_incident(
    *,
    incident_type="process_missing",
    metric=METRIC,
    observed_value=0,
    threshold=1,
    severity="warning",
    status="open"
):
    """Create a representative incident for orchestration tests."""

    incident = Incident(
        incident_type=incident_type,
        metric=metric,
        observed_value=observed_value,
        threshold=threshold,
        severity=severity,
        hostname="TestHost",
        incident_id=INCIDENT_ID
    )

    incident.status = status

    if status == "resolved":
        incident.resolved_at = datetime.now()
        incident.last_updated = incident.resolved_at

    return incident


def successful_email_result():
    return {
        "attempted": True,
        "success": True,
        "details": "Email sent."
    }


def test_format_incident_target_handles_non_resource_types():
    assert (
        opswatch_main.format_incident_target(
            make_incident()
        )
        == "process=demo_service.py"
    )

    assert (
        opswatch_main.format_incident_target(
            make_incident(
                incident_type="dns_failure",
                metric="dns:example.com"
            )
        )
        == "target=example.com"
    )

    assert (
        opswatch_main.format_incident_target(
            make_incident(
                incident_type="network_unreachable",
                metric="network:1.1.1.1:443"
            )
        )
        == "target=1.1.1.1:443"
    )

    assert (
        opswatch_main.format_incident_target(
            make_incident(
                incident_type="log_error",
                metric="log:demo_app.log"
            )
        )
        == "log=demo_app.log"
    )


def test_format_incident_details_handles_resource_and_log_incidents():
    cpu_incident = make_incident(
        incident_type="high_cpu",
        metric="cpu_percent",
        observed_value=91.5,
        threshold=80
    )

    log_incident = make_incident(
        incident_type="log_error",
        metric="log:demo_app.log",
        observed_value=3,
        threshold=1
    )

    assert (
        opswatch_main.format_incident_details(
            cpu_incident
        )
        == "value=91.5% | threshold=80%"
    )

    assert (
        opswatch_main.format_incident_details(
            log_incident
        )
        == "log=demo_app.log | matches=3"
    )


def test_remediation_failure_reported_detects_exhaustion_event(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        opswatch_main,
        "get_incident_events",
        lambda incident_id: [
            {
                "event_type": "opened"
            },
            {
                "event_type": "remediation_exhausted"
            }
        ]
    )

    assert (
        opswatch_main.remediation_failure_reported(
            incident
        )
        is True
    )


def test_should_retry_allows_restored_incident_without_attempts(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        opswatch_main,
        "REMEDIATION_RETRY_ENABLED",
        True
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_remediation_action",
        lambda incident: {
            "enabled": True
        }
    )

    monkeypatch.setattr(
        opswatch_main,
        "REMEDIATION_MAX_ATTEMPTS",
        3
    )

    assert (
        opswatch_main.should_retry_remediation(
            incident,
            []
        )
        is True
    )


def test_should_retry_respects_cooldown(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        opswatch_main,
        "REMEDIATION_RETRY_ENABLED",
        True
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_remediation_action",
        lambda incident: {
            "enabled": True
        }
    )

    monkeypatch.setattr(
        opswatch_main,
        "REMEDIATION_RETRY_INTERVAL",
        30
    )

    monkeypatch.setattr(
        opswatch_main,
        "REMEDIATION_MAX_ATTEMPTS",
        3
    )

    recent_attempt = (
        datetime.now()
        - timedelta(seconds=5)
    ).isoformat()

    old_attempt = (
        datetime.now()
        - timedelta(seconds=60)
    ).isoformat()

    assert (
        opswatch_main.should_retry_remediation(
            incident,
            [
                {
                    "attempted_at":
                        recent_attempt
                }
            ]
        )
        is False
    )

    assert (
        opswatch_main.should_retry_remediation(
            incident,
            [
                {
                    "attempted_at":
                        old_attempt
                }
            ]
        )
        is True
    )


def test_should_retry_stops_at_max_attempts(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        opswatch_main,
        "REMEDIATION_RETRY_ENABLED",
        True
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_remediation_action",
        lambda incident: {
            "enabled": True
        }
    )

    monkeypatch.setattr(
        opswatch_main,
        "REMEDIATION_MAX_ATTEMPTS",
        3
    )

    events = [
        {
            "attempted_at":
                datetime.now().isoformat()
        }
        for _ in range(3)
    ]

    assert (
        opswatch_main.should_retry_remediation(
            incident,
            events
        )
        is False
    )


def test_attempt_automatic_remediation_persists_attempt(
    monkeypatch
):
    incident = make_incident()

    remediation_result = {
        "attempted": True,
        "success": True,
        "incident_id": INCIDENT_ID,
        "metric": METRIC,
        "action": "python demos/demo_service.py",
        "process_id": 1234,
        "details": (
            "Remediation process started successfully."
        )
    }

    monkeypatch.setattr(
        opswatch_main,
        "remediate_incident",
        lambda incident: remediation_result
    )

    saved = []

    monkeypatch.setattr(
        opswatch_main,
        "insert_remediation_event",
        lambda result: saved.append(result)
    )

    result = (
        opswatch_main.attempt_automatic_remediation(
            incident,
            1
        )
    )

    assert result == remediation_result
    assert saved == [
        remediation_result
    ]


def test_attempt_automatic_remediation_does_not_persist_unattempted_result(
    monkeypatch
):
    incident = make_incident()

    remediation_result = {
        "attempted": False,
        "success": False,
        "incident_id": INCIDENT_ID,
        "metric": METRIC,
        "action": None,
        "details": "No approved action."
    }

    monkeypatch.setattr(
        opswatch_main,
        "remediate_incident",
        lambda incident: remediation_result
    )

    def fail_if_saved(result):
        raise AssertionError(
            "Unattempted remediation must not be persisted."
        )

    monkeypatch.setattr(
        opswatch_main,
        "insert_remediation_event",
        fail_if_saved
    )

    result = (
        opswatch_main.attempt_automatic_remediation(
            incident,
            1
        )
    )

    assert result == remediation_result


def test_report_remediation_exhausted_sends_email_and_marks_event(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        opswatch_main,
        "remediation_failure_reported",
        lambda incident: False
    )

    email_calls = []

    def fake_send_notification(
        event_type,
        incident,
        remediation_result=None
    ):
        email_calls.append(
            {
                "event_type": event_type,
                "incident": incident,
                "remediation_result":
                    remediation_result
            }
        )

        return successful_email_result()

    monkeypatch.setattr(
        opswatch_main,
        "send_incident_notification",
        fake_send_notification
    )

    monkeypatch.setattr(
        opswatch_main,
        "handle_email_result",
        lambda *args, **kwargs: None
    )

    saved_events = []

    monkeypatch.setattr(
        opswatch_main,
        "insert_incident_event",
        lambda incident, event_type, *args: (
            saved_events.append(
                event_type
            )
        )
    )

    remediation_events = [
        {
            "success": True,
            "action": "action one",
            "process_id": 1
        },
        {
            "success": True,
            "action": "action two",
            "process_id": 2
        },
        {
            "success": True,
            "action": "action three",
            "process_id": 3
        }
    ]

    opswatch_main.report_remediation_exhausted(
        incident,
        remediation_events
    )

    assert len(email_calls) == 1
    assert (
        email_calls[0]["event_type"]
        == "remediation_failure"
    )

    result = email_calls[0][
        "remediation_result"
    ]

    assert result["success"] is False
    assert (
        "3 attempt(s)"
        in result["details"]
    )

    assert saved_events == [
        "remediation_exhausted"
    ]


def test_report_remediation_exhausted_is_not_duplicated(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        opswatch_main,
        "remediation_failure_reported",
        lambda incident: True
    )

    def fail_if_called(*args, **kwargs):
        raise AssertionError(
            "Duplicate exhaustion handling must not occur."
        )

    monkeypatch.setattr(
        opswatch_main,
        "send_incident_notification",
        fail_if_called
    )

    monkeypatch.setattr(
        opswatch_main,
        "insert_incident_event",
        fail_if_called
    )

    opswatch_main.report_remediation_exhausted(
        incident,
        [
            {
                "success": True,
                "action": "action",
                "process_id": 1
            }
        ]
    )


def test_resolution_notification_uses_remediation_success_when_recovered(
    monkeypatch
):
    incident = make_incident(
        status="resolved"
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_remediation_events",
        lambda incident_id: [
            {
                "success": True,
                "action": "python demo.py",
                "process_id": 555
            }
        ]
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_incident_events",
        lambda incident_id: [
            {
                "event_type": "opened"
            },
            {
                "event_type": "resolved"
            }
        ]
    )

    calls = []

    def fake_send(
        event_type,
        incident,
        remediation_result=None
    ):
        calls.append(
            (
                event_type,
                remediation_result
            )
        )

        return successful_email_result()

    monkeypatch.setattr(
        opswatch_main,
        "send_incident_notification",
        fake_send
    )

    monkeypatch.setattr(
        opswatch_main,
        "handle_email_result",
        lambda *args, **kwargs: None
    )

    opswatch_main.send_resolution_notification(
        incident
    )

    assert len(calls) == 1
    assert calls[0][0] == (
        "remediation_success"
    )

    remediation_result = calls[0][1]

    assert remediation_result["success"] is True
    assert remediation_result["process_id"] == 555


def test_resolution_notification_uses_normal_resolved_after_exhaustion(
    monkeypatch
):
    incident = make_incident(
        status="resolved"
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_remediation_events",
        lambda incident_id: [
            {
                "success": True,
                "action": "python demo.py",
                "process_id": 555
            }
        ]
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_incident_events",
        lambda incident_id: [
            {
                "event_type":
                    "remediation_exhausted"
            },
            {
                "event_type":
                    "resolved"
            }
        ]
    )

    calls = []

    def fake_send(
        event_type,
        incident,
        remediation_result=None
    ):
        calls.append(
            (
                event_type,
                remediation_result
            )
        )

        return successful_email_result()

    monkeypatch.setattr(
        opswatch_main,
        "send_incident_notification",
        fake_send
    )

    monkeypatch.setattr(
        opswatch_main,
        "handle_email_result",
        lambda *args, **kwargs: None
    )

    opswatch_main.send_resolution_notification(
        incident
    )

    assert calls == [
        (
            "resolved",
            None
        )
    ]


def test_resolution_notification_uses_normal_resolved_without_remediation(
    monkeypatch
):
    incident = make_incident(
        status="resolved"
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_remediation_events",
        lambda incident_id: []
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_incident_events",
        lambda incident_id: [
            {
                "event_type": "resolved"
            }
        ]
    )

    calls = []

    def fake_send(
        event_type,
        incident,
        remediation_result=None
    ):
        calls.append(
            (
                event_type,
                remediation_result
            )
        )

        return successful_email_result()

    monkeypatch.setattr(
        opswatch_main,
        "send_incident_notification",
        fake_send
    )

    monkeypatch.setattr(
        opswatch_main,
        "handle_email_result",
        lambda *args, **kwargs: None
    )

    opswatch_main.send_resolution_notification(
        incident
    )

    assert calls == [
        (
            "resolved",
            None
        )
    ]


def test_main_opened_incident_is_persisted_notified_and_evented(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        opswatch_main,
        "initialize_database",
        lambda: None
    )

    monkeypatch.setattr(
        opswatch_main,
        "load_open_incidents",
        lambda: []
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_system_metrics",
        lambda: {
            "cpu_percent": 10,
            "memory_percent": 20,
            "disk_percent": 30
        }
    )

    monkeypatch.setattr(
        opswatch_main,
        "check_system_health",
        lambda metrics: [
            incident
        ]
    )

    class FakeIncidentManager:
        def __init__(
            self,
            existing_incidents
        ):
            pass

        def process_incidents(
            self,
            detected_incidents
        ):
            return {
                "opened": [incident],
                "active": [],
                "resolved": []
            }

    monkeypatch.setattr(
        opswatch_main,
        "IncidentManager",
        FakeIncidentManager
    )

    saved_incidents = []
    saved_events = []
    notifications = []

    monkeypatch.setattr(
        opswatch_main,
        "insert_incident",
        lambda incident: (
            saved_incidents.append(
                incident
            )
        )
    )

    monkeypatch.setattr(
        opswatch_main,
        "insert_incident_event",
        lambda incident, event_type, *args: (
            saved_events.append(
                event_type
            )
        )
    )

    def fake_send(
        event_type,
        incident,
        remediation_result=None
    ):
        notifications.append(
            event_type
        )

        return successful_email_result()

    monkeypatch.setattr(
        opswatch_main,
        "send_incident_notification",
        fake_send
    )

    monkeypatch.setattr(
        opswatch_main,
        "handle_email_result",
        lambda *args, **kwargs: None
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_remediation_action",
        lambda incident: None
    )

    def stop_after_one_cycle(
        seconds
    ):
        raise KeyboardInterrupt

    monkeypatch.setattr(
        opswatch_main.time,
        "sleep",
        stop_after_one_cycle
    )

    opswatch_main.main()

    assert saved_incidents == [
        incident
    ]
    assert saved_events == [
        "opened"
    ]
    assert notifications == [
        "opened"
    ]


def test_main_active_incident_retries_when_eligible(
    monkeypatch
):
    incident = make_incident()
    incident.occurrence_count = 2

    monkeypatch.setattr(
        opswatch_main,
        "initialize_database",
        lambda: None
    )

    monkeypatch.setattr(
        opswatch_main,
        "load_open_incidents",
        lambda: []
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_system_metrics",
        lambda: {
            "cpu_percent": 10,
            "memory_percent": 20,
            "disk_percent": 30
        }
    )

    monkeypatch.setattr(
        opswatch_main,
        "check_system_health",
        lambda metrics: [
            incident
        ]
    )

    class FakeIncidentManager:
        def __init__(
            self,
            existing_incidents
        ):
            pass

        def process_incidents(
            self,
            detected_incidents
        ):
            return {
                "opened": [],
                "active": [incident],
                "resolved": []
            }

    monkeypatch.setattr(
        opswatch_main,
        "IncidentManager",
        FakeIncidentManager
    )

    updated = []
    events = []

    monkeypatch.setattr(
        opswatch_main,
        "update_incident",
        lambda incident: (
            updated.append(
                incident
            )
        )
    )

    monkeypatch.setattr(
        opswatch_main,
        "insert_incident_event",
        lambda incident, event_type, *args: (
            events.append(
                event_type
            )
        )
    )

    remediation_events = [
        {
            "attempted_at": (
                datetime.now()
                - timedelta(minutes=5)
            ).isoformat()
        }
    ]

    monkeypatch.setattr(
        opswatch_main,
        "get_remediation_events",
        lambda incident_id: (
            remediation_events
        )
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_remediation_action",
        lambda incident: {
            "enabled": True
        }
    )

    monkeypatch.setattr(
        opswatch_main,
        "should_retry_remediation",
        lambda incident, events: True
    )

    attempts = []

    monkeypatch.setattr(
        opswatch_main,
        "attempt_automatic_remediation",
        lambda incident, attempt_number: (
            attempts.append(
                attempt_number
            )
        )
    )

    monkeypatch.setattr(
        opswatch_main,
        "REMEDIATION_MAX_ATTEMPTS",
        3
    )

    def stop_after_one_cycle(
        seconds
    ):
        raise KeyboardInterrupt

    monkeypatch.setattr(
        opswatch_main.time,
        "sleep",
        stop_after_one_cycle
    )

    opswatch_main.main()

    assert updated == [
        incident
    ]
    assert events == [
        "active"
    ]
    assert attempts == [
        2
    ]


def test_main_resolved_incident_is_updated_evented_and_notified(
    monkeypatch
):
    incident = make_incident(
        status="resolved"
    )

    monkeypatch.setattr(
        opswatch_main,
        "initialize_database",
        lambda: None
    )

    monkeypatch.setattr(
        opswatch_main,
        "load_open_incidents",
        lambda: []
    )

    monkeypatch.setattr(
        opswatch_main,
        "get_system_metrics",
        lambda: {
            "cpu_percent": 10,
            "memory_percent": 20,
            "disk_percent": 30
        }
    )

    monkeypatch.setattr(
        opswatch_main,
        "check_system_health",
        lambda metrics: []
    )

    class FakeIncidentManager:
        def __init__(
            self,
            existing_incidents
        ):
            pass

        def process_incidents(
            self,
            detected_incidents
        ):
            return {
                "opened": [],
                "active": [],
                "resolved": [incident]
            }

    monkeypatch.setattr(
        opswatch_main,
        "IncidentManager",
        FakeIncidentManager
    )

    updated = []
    events = []
    notifications = []

    monkeypatch.setattr(
        opswatch_main,
        "update_incident",
        lambda incident: (
            updated.append(
                incident
            )
        )
    )

    monkeypatch.setattr(
        opswatch_main,
        "insert_incident_event",
        lambda incident, event_type, *args: (
            events.append(
                event_type
            )
        )
    )

    monkeypatch.setattr(
        opswatch_main,
        "send_resolution_notification",
        lambda incident: (
            notifications.append(
                incident
            )
        )
    )

    def stop_after_one_cycle(
        seconds
    ):
        raise KeyboardInterrupt

    monkeypatch.setattr(
        opswatch_main.time,
        "sleep",
        stop_after_one_cycle
    )

    opswatch_main.main()

    assert updated == [
        incident
    ]
    assert events == [
        "resolved"
    ]
    assert notifications == [
        incident
    ]
