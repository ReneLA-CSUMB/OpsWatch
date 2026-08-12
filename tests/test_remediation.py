from datetime import datetime, timedelta
from types import SimpleNamespace

from core.incident import Incident
import services.remediation as remediation


INCIDENT_ID = "remediation-test-incident-001"
METRIC = "process:demo_service.py"


def make_incident(
    *,
    metric=METRIC,
    incident_id=INCIDENT_ID
):
    """Create a representative incident for remediation tests."""

    return Incident(
        incident_type="process_missing",
        metric=metric,
        observed_value=0,
        threshold=1,
        severity="warning",
        hostname="TestHost",
        incident_id=incident_id
    )


def enabled_action():
    """Return a valid allowlisted remediation action."""

    return {
        "enabled": True,
        "command": [
            "python",
            "demos/demo_service.py"
        ]
    }


def test_get_remediation_action_returns_allowlisted_action(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    actions = {
        METRIC: enabled_action()
    }

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        actions
    )

    result = remediation.get_remediation_action(
        incident
    )

    assert result == actions[METRIC]


def test_get_remediation_action_returns_none_when_globally_disabled(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        False
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: enabled_action()
        }
    )

    assert (
        remediation.get_remediation_action(
            incident
        )
        is None
    )


def test_get_remediation_action_returns_none_for_unapproved_metric(
    monkeypatch
):
    incident = make_incident(
        metric="process:not-approved.py"
    )

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: enabled_action()
        }
    )

    assert (
        remediation.get_remediation_action(
            incident
        )
        is None
    )


def test_get_remediation_action_returns_none_when_action_disabled(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: {
                "enabled": False,
                "command": [
                    "python",
                    "demos/demo_service.py"
                ]
            }
        }
    )

    assert (
        remediation.get_remediation_action(
            incident
        )
        is None
    )


def test_prepare_command_replaces_python_with_current_interpreter():
    original = [
        "python",
        "demos/demo_service.py"
    ]

    prepared = remediation.prepare_command(
        original
    )

    assert prepared == [
        remediation.sys.executable,
        "demos/demo_service.py"
    ]

    # The configured command must not be mutated.
    assert original == [
        "python",
        "demos/demo_service.py"
    ]


def test_prepare_command_preserves_non_python_executable():
    command = [
        "example.exe",
        "--flag"
    ]

    assert (
        remediation.prepare_command(
            command
        )
        == command
    )


def test_prepare_command_rejects_non_list():
    try:
        remediation.prepare_command(
            "python demos/demo_service.py"
        )
    except ValueError as error:
        assert (
            str(error)
            == "Remediation command must be a list."
        )
    else:
        raise AssertionError(
            "Expected ValueError for non-list command."
        )


def test_prepare_command_rejects_empty_list():
    try:
        remediation.prepare_command(
            []
        )
    except ValueError as error:
        assert (
            str(error)
            == "Remediation command cannot be empty."
        )
    else:
        raise AssertionError(
            "Expected ValueError for empty command."
        )


def test_prepare_command_rejects_non_string_argument():
    try:
        remediation.prepare_command(
            [
                "python",
                123
            ]
        )
    except ValueError as error:
        assert (
            str(error)
            == (
                "Every remediation command argument "
                "must be a string."
            )
        )
    else:
        raise AssertionError(
            "Expected ValueError for non-string argument."
        )


def test_remediate_incident_does_not_attempt_unapproved_action(
    monkeypatch
):
    incident = make_incident(
        metric="process:not-approved.py"
    )

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: enabled_action()
        }
    )

    def fail_if_popen_called(*args, **kwargs):
        raise AssertionError(
            "Popen must not run for an unapproved incident."
        )

    monkeypatch.setattr(
        remediation.subprocess,
        "Popen",
        fail_if_popen_called
    )

    result = remediation.remediate_incident(
        incident
    )

    assert result["attempted"] is False
    assert result["success"] is False
    assert result["action"] is None
    assert result["metric"] == (
        "process:not-approved.py"
    )


def test_remediate_incident_launches_allowlisted_command_safely(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: enabled_action()
        }
    )

    received = {}

    def fake_popen(
        command,
        cwd,
        shell
    ):
        received["command"] = command
        received["cwd"] = cwd
        received["shell"] = shell

        return SimpleNamespace(
            pid=4321
        )

    monkeypatch.setattr(
        remediation.subprocess,
        "Popen",
        fake_popen
    )

    result = remediation.remediate_incident(
        incident
    )

    assert result["attempted"] is True
    assert result["success"] is True
    assert result["process_id"] == 4321

    assert received["command"] == [
        remediation.sys.executable,
        "demos/demo_service.py"
    ]

    assert (
        received["cwd"]
        == remediation.PROJECT_DIRECTORY
    )

    assert received["shell"] is False


def test_remediate_incident_uses_configuration_not_incident_input(
    monkeypatch
):
    incident = make_incident(
        metric=METRIC
    )

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    configured_command = [
        "python",
        "demos/demo_service.py"
    ]

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: {
                "enabled": True,
                "command": configured_command
            }
        }
    )

    received = {}

    def fake_popen(
        command,
        cwd,
        shell
    ):
        received["command"] = command

        return SimpleNamespace(
            pid=100
        )

    monkeypatch.setattr(
        remediation.subprocess,
        "Popen",
        fake_popen
    )

    remediation.remediate_incident(
        incident
    )

    assert received["command"] == [
        remediation.sys.executable,
        "demos/demo_service.py"
    ]


def test_remediate_incident_handles_oserror_cleanly(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: enabled_action()
        }
    )

    def fail_popen(
        command,
        cwd,
        shell
    ):
        raise OSError(
            "Unable to start process"
        )

    monkeypatch.setattr(
        remediation.subprocess,
        "Popen",
        fail_popen
    )

    result = remediation.remediate_incident(
        incident
    )

    assert result["attempted"] is True
    assert result["success"] is False
    assert result["details"] == (
        "Unable to start process"
    )


def test_remediate_incident_handles_invalid_command_cleanly(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: {
                "enabled": True,
                "command": []
            }
        }
    )

    def fail_if_popen_called(*args, **kwargs):
        raise AssertionError(
            "Popen must not run for an invalid command."
        )

    monkeypatch.setattr(
        remediation.subprocess,
        "Popen",
        fail_if_popen_called
    )

    result = remediation.remediate_incident(
        incident
    )

    assert result["attempted"] is True
    assert result["success"] is False
    assert result["details"] == (
        "Remediation command cannot be empty."
    )


def test_launch_success_does_not_change_incident_status(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: enabled_action()
        }
    )

    monkeypatch.setattr(
        remediation.subprocess,
        "Popen",
        lambda command, cwd, shell: (
            SimpleNamespace(
                pid=2222
            )
        )
    )

    result = remediation.remediate_incident(
        incident
    )

    assert result["success"] is True

    # Command launch success is not health recovery.
    assert incident.status == "open"
    assert incident.resolved_at is None


def test_should_retry_returns_false_when_auto_remediation_disabled(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        False
    )

    assert (
        remediation.should_retry_remediation(
            incident
        )
        is False
    )


def test_should_retry_returns_false_when_retry_disabled(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_RETRY_ENABLED",
        False
    )

    assert (
        remediation.should_retry_remediation(
            incident
        )
        is False
    )


def test_should_retry_returns_false_without_approved_action(
    monkeypatch
):
    incident = make_incident(
        metric="process:not-approved.py"
    )

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_RETRY_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: enabled_action()
        }
    )

    assert (
        remediation.should_retry_remediation(
            incident
        )
        is False
    )


def test_should_retry_returns_false_when_no_previous_attempts(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_RETRY_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: enabled_action()
        }
    )

    monkeypatch.setattr(
        remediation,
        "get_remediation_events",
        lambda incident_id: []
    )

    assert (
        remediation.should_retry_remediation(
            incident
        )
        is False
    )


def test_should_retry_returns_false_during_cooldown(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_RETRY_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: enabled_action()
        }
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_RETRY_INTERVAL",
        30
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_MAX_ATTEMPTS",
        3
    )

    recent_attempt = (
        datetime.now()
        - timedelta(
            seconds=5
        )
    ).isoformat()

    monkeypatch.setattr(
        remediation,
        "get_remediation_events",
        lambda incident_id: [
            {
                "attempted_at":
                    recent_attempt
            }
        ]
    )

    assert (
        remediation.should_retry_remediation(
            incident
        )
        is False
    )


def test_should_retry_returns_true_after_cooldown(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_RETRY_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: enabled_action()
        }
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_RETRY_INTERVAL",
        30
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_MAX_ATTEMPTS",
        3
    )

    old_attempt = (
        datetime.now()
        - timedelta(
            seconds=60
        )
    ).isoformat()

    monkeypatch.setattr(
        remediation,
        "get_remediation_events",
        lambda incident_id: [
            {
                "attempted_at":
                    old_attempt
            }
        ]
    )

    assert (
        remediation.should_retry_remediation(
            incident
        )
        is True
    )


def test_should_retry_returns_false_at_max_attempts(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        remediation,
        "AUTO_REMEDIATION_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_RETRY_ENABLED",
        True
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_ACTIONS",
        {
            METRIC: enabled_action()
        }
    )

    monkeypatch.setattr(
        remediation,
        "REMEDIATION_MAX_ATTEMPTS",
        3
    )

    old_attempt = (
        datetime.now()
        - timedelta(
            minutes=5
        )
    ).isoformat()

    monkeypatch.setattr(
        remediation,
        "get_remediation_events",
        lambda incident_id: [
            {
                "attempted_at":
                    old_attempt
            },
            {
                "attempted_at":
                    old_attempt
            },
            {
                "attempted_at":
                    old_attempt
            }
        ]
    )

    assert (
        remediation.should_retry_remediation(
            incident
        )
        is False
    )
