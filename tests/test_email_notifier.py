from datetime import datetime

from core.incident import Incident
import services.email_notifier as notifier


INCIDENT_ID = "email-test-incident-001"


def make_incident(
    *,
    incident_type="process_missing",
    metric="process:demo_service.py",
    status="open"
):
    """Create a representative incident for email tests."""

    incident = Incident(
        incident_type=incident_type,
        metric=metric,
        observed_value=0,
        threshold=1,
        severity="warning",
        hostname="TestHost",
        incident_id=INCIDENT_ID,
        timestamp=datetime(
            2026,
            8,
            11,
            19,
            0,
            0
        ),
        last_updated=datetime(
            2026,
            8,
            11,
            19,
            0,
            0
        )
    )

    incident.status = status

    if status == "resolved":
        incident.resolved_at = datetime(
            2026,
            8,
            11,
            19,
            5,
            0
        )
        incident.last_updated = (
            incident.resolved_at
        )

    return incident


def test_get_email_password_reads_environment(
    monkeypatch
):
    monkeypatch.setenv(
        notifier.PASSWORD_ENVIRONMENT_VARIABLE,
        "fake-test-password"
    )

    assert (
        notifier.get_email_password()
        == "fake-test-password"
    )


def test_get_email_password_raises_when_missing(
    monkeypatch
):
    monkeypatch.delenv(
        notifier.PASSWORD_ENVIRONMENT_VARIABLE,
        raising=False
    )

    try:
        notifier.get_email_password()

    except RuntimeError as error:
        assert (
            "OPSWATCH_EMAIL_PASSWORD "
            "environment variable is not set."
            == str(error)
        )

    else:
        raise AssertionError(
            "Expected RuntimeError when email password is missing."
        )


def test_should_send_notification_returns_false_when_globally_disabled(
    monkeypatch
):
    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFICATIONS_ENABLED",
        False
    )

    assert (
        notifier.should_send_notification(
            "opened"
        )
        is False
    )


def test_should_send_notification_honors_event_toggles(
    monkeypatch
):
    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFICATIONS_ENABLED",
        True
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFY_ON_OPEN",
        True
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFY_ON_RESOLVED",
        False
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFY_ON_REMEDIATION_SUCCESS",
        True
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFY_ON_REMEDIATION_FAILURE",
        False
    )

    assert (
        notifier.should_send_notification(
            "opened"
        )
        is True
    )

    assert (
        notifier.should_send_notification(
            "resolved"
        )
        is False
    )

    assert (
        notifier.should_send_notification(
            "remediation_success"
        )
        is True
    )

    assert (
        notifier.should_send_notification(
            "remediation_failure"
        )
        is False
    )


def test_should_send_notification_rejects_unknown_event(
    monkeypatch
):
    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFICATIONS_ENABLED",
        True
    )

    assert (
        notifier.should_send_notification(
            "unknown_event"
        )
        is False
    )


def test_format_incident_target_handles_supported_types():
    assert (
        notifier.format_incident_target(
            make_incident()
        )
        == "demo_service.py"
    )

    assert (
        notifier.format_incident_target(
            make_incident(
                incident_type="dns_failure",
                metric="dns:example.com"
            )
        )
        == "example.com"
    )

    assert (
        notifier.format_incident_target(
            make_incident(
                incident_type="network_unreachable",
                metric="network:1.1.1.1:443"
            )
        )
        == "1.1.1.1:443"
    )

    assert (
        notifier.format_incident_target(
            make_incident(
                incident_type="log_error",
                metric="log:demo_app.log"
            )
        )
        == "demo_app.log"
    )


def test_build_subject_uses_expected_labels():
    incident = make_incident()

    assert (
        notifier.build_subject(
            "opened",
            incident
        )
        == (
            "[OpsWatch] Incident Opened: "
            "process_missing"
        )
    )

    assert (
        notifier.build_subject(
            "resolved",
            incident
        )
        == (
            "[OpsWatch] Incident Resolved: "
            "process_missing"
        )
    )

    assert (
        notifier.build_subject(
            "remediation_success",
            incident
        )
        == (
            "[OpsWatch] Remediation Successful: "
            "process_missing"
        )
    )

    assert (
        notifier.build_subject(
            "remediation_failure",
            incident
        )
        == (
            "[OpsWatch] Remediation Failed: "
            "process_missing"
        )
    )


def test_build_subject_uses_default_for_unknown_event():
    incident = make_incident()

    assert (
        notifier.build_subject(
            "something_else",
            incident
        )
        == (
            "[OpsWatch] OpsWatch Notification: "
            "process_missing"
        )
    )


def test_build_body_contains_incident_fields():
    incident = make_incident()

    body = notifier.build_body(
        "opened",
        incident
    )

    assert "OpsWatch Notification" in body
    assert "Event: opened" in body
    assert (
        f"Incident ID: {INCIDENT_ID}"
        in body
    )
    assert "Host: TestHost" in body
    assert "Type: process_missing" in body
    assert "Target: demo_service.py" in body
    assert "Severity: warning" in body
    assert "Status: open" in body
    assert "Occurrences: 1" in body
    assert (
        "Opened: 2026-08-11T19:00:00"
        in body
    )


def test_build_body_includes_resolved_timestamp():
    incident = make_incident(
        status="resolved"
    )

    body = notifier.build_body(
        "resolved",
        incident
    )

    assert (
        "Resolved: 2026-08-11T19:05:00"
        in body
    )


def test_build_body_includes_remediation_details():
    incident = make_incident()

    remediation_result = {
        "attempted": True,
        "success": True,
        "action": "python demos/demo_service.py",
        "process_id": 4321,
        "details": "Process started."
    }

    body = notifier.build_body(
        "remediation_success",
        incident,
        remediation_result
    )

    assert "Remediation" in body
    assert "Attempted: True" in body
    assert "Success: True" in body
    assert (
        "Action: python demos/demo_service.py"
        in body
    )
    assert "Process ID: 4321" in body
    assert "Details: Process started." in body


def test_send_email_returns_disabled_result(
    monkeypatch
):
    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFICATIONS_ENABLED",
        False
    )

    result = notifier.send_email(
        "Subject",
        "Body"
    )

    assert result == {
        "attempted": False,
        "success": False,
        "details":
            "Email notifications are disabled."
    }


def test_send_email_rejects_missing_sender(
    monkeypatch
):
    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFICATIONS_ENABLED",
        True
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_SENDER",
        ""
    )

    result = notifier.send_email(
        "Subject",
        "Body"
    )

    assert result["attempted"] is False
    assert result["success"] is False
    assert result["details"] == (
        "EMAIL_SENDER is not configured."
    )


def test_send_email_rejects_missing_recipients(
    monkeypatch
):
    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFICATIONS_ENABLED",
        True
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_SENDER",
        "sender@example.com"
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_RECIPIENTS",
        []
    )

    result = notifier.send_email(
        "Subject",
        "Body"
    )

    assert result["attempted"] is False
    assert result["success"] is False
    assert result["details"] == (
        "No email recipients are configured."
    )


def test_send_email_uses_smtp_tls_login_and_send(
    monkeypatch
):
    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFICATIONS_ENABLED",
        True
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_SMTP_HOST",
        "smtp.example.com"
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_SMTP_PORT",
        587
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_SENDER",
        "sender@example.com"
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_RECIPIENTS",
        [
            "one@example.com",
            "two@example.com"
        ]
    )

    monkeypatch.setenv(
        notifier.PASSWORD_ENVIRONMENT_VARIABLE,
        "fake-password"
    )

    calls = []

    class FakeSMTP:
        def __init__(
            self,
            host,
            port,
            timeout
        ):
            calls.append(
                (
                    "connect",
                    host,
                    port,
                    timeout
                )
            )

        def __enter__(self):
            return self

        def __exit__(
            self,
            exc_type,
            exc_value,
            traceback
        ):
            calls.append(
                (
                    "close",
                )
            )
            return False

        def ehlo(self):
            calls.append(
                (
                    "ehlo",
                )
            )

        def starttls(self):
            calls.append(
                (
                    "starttls",
                )
            )

        def login(
            self,
            sender,
            password
        ):
            calls.append(
                (
                    "login",
                    sender,
                    password
                )
            )

        def send_message(
            self,
            message
        ):
            calls.append(
                (
                    "send_message",
                    message
                )
            )

    monkeypatch.setattr(
        notifier.smtplib,
        "SMTP",
        FakeSMTP
    )

    result = notifier.send_email(
        "Test Subject",
        "Test Body"
    )

    assert result["attempted"] is True
    assert result["success"] is True

    assert calls[0] == (
        "connect",
        "smtp.example.com",
        587,
        10
    )

    assert calls[1] == (
        "ehlo",
    )

    assert calls[2] == (
        "starttls",
    )

    assert calls[3] == (
        "ehlo",
    )

    assert calls[4] == (
        "login",
        "sender@example.com",
        "fake-password"
    )

    assert calls[5][0] == (
        "send_message"
    )

    message = calls[5][1]

    assert (
        message["From"]
        == "sender@example.com"
    )

    assert (
        message["To"]
        == (
            "one@example.com, "
            "two@example.com"
        )
    )

    assert (
        message["Subject"]
        == "Test Subject"
    )

    assert (
        "Test Body"
        in message.get_content()
    )


def test_send_email_handles_missing_password_cleanly(
    monkeypatch
):
    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFICATIONS_ENABLED",
        True
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_SENDER",
        "sender@example.com"
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_RECIPIENTS",
        [
            "recipient@example.com"
        ]
    )

    monkeypatch.delenv(
        notifier.PASSWORD_ENVIRONMENT_VARIABLE,
        raising=False
    )

    result = notifier.send_email(
        "Subject",
        "Body"
    )

    assert result["attempted"] is True
    assert result["success"] is False
    assert (
        "OPSWATCH_EMAIL_PASSWORD "
        "environment variable is not set."
        == result["details"]
    )


def test_send_email_handles_smtp_failure_cleanly(
    monkeypatch
):
    monkeypatch.setattr(
        notifier,
        "EMAIL_NOTIFICATIONS_ENABLED",
        True
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_SENDER",
        "sender@example.com"
    )

    monkeypatch.setattr(
        notifier,
        "EMAIL_RECIPIENTS",
        [
            "recipient@example.com"
        ]
    )

    monkeypatch.setenv(
        notifier.PASSWORD_ENVIRONMENT_VARIABLE,
        "fake-password"
    )

    class FailingSMTP:
        def __init__(
            self,
            host,
            port,
            timeout
        ):
            raise notifier.smtplib.SMTPException(
                "SMTP connection failed"
            )

    monkeypatch.setattr(
        notifier.smtplib,
        "SMTP",
        FailingSMTP
    )

    result = notifier.send_email(
        "Subject",
        "Body"
    )

    assert result["attempted"] is True
    assert result["success"] is False
    assert result["details"] == (
        "SMTP connection failed"
    )


def test_send_incident_notification_skips_disabled_event(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        notifier,
        "should_send_notification",
        lambda event_type: False
    )

    def fail_if_send_email_called(*args, **kwargs):
        raise AssertionError(
            "send_email must not run for a disabled event."
        )

    monkeypatch.setattr(
        notifier,
        "send_email",
        fail_if_send_email_called
    )

    result = (
        notifier.send_incident_notification(
            "opened",
            incident
        )
    )

    assert result["attempted"] is False
    assert result["success"] is False
    assert (
        "Notifications for 'opened' are disabled."
        == result["details"]
    )


def test_send_incident_notification_builds_subject_and_body(
    monkeypatch
):
    incident = make_incident()

    monkeypatch.setattr(
        notifier,
        "should_send_notification",
        lambda event_type: True
    )

    received = {}

    def fake_send_email(
        subject,
        body
    ):
        received["subject"] = subject
        received["body"] = body

        return {
            "attempted": True,
            "success": True,
            "details": "Email sent."
        }

    monkeypatch.setattr(
        notifier,
        "send_email",
        fake_send_email
    )

    result = (
        notifier.send_incident_notification(
            "opened",
            incident
        )
    )

    assert result["success"] is True
    assert (
        received["subject"]
        == (
            "[OpsWatch] Incident Opened: "
            "process_missing"
        )
    )

    assert "Event: opened" in (
        received["body"]
    )

    assert (
        f"Incident ID: {INCIDENT_ID}"
        in received["body"]
    )


def test_send_incident_notification_forwards_remediation_result(
    monkeypatch
):
    incident = make_incident()

    remediation_result = {
        "attempted": True,
        "success": False,
        "action": "python demos/demo_service.py",
        "process_id": 999,
        "details": "Still unhealthy."
    }

    monkeypatch.setattr(
        notifier,
        "should_send_notification",
        lambda event_type: True
    )

    received = {}

    def fake_send_email(
        subject,
        body
    ):
        received["body"] = body

        return {
            "attempted": True,
            "success": True,
            "details": "Email sent."
        }

    monkeypatch.setattr(
        notifier,
        "send_email",
        fake_send_email
    )

    result = (
        notifier.send_incident_notification(
            "remediation_failure",
            incident,
            remediation_result
        )
    )

    assert result["success"] is True
    assert "Success: False" in (
        received["body"]
    )
    assert "Process ID: 999" in (
        received["body"]
    )
    assert "Still unhealthy." in (
        received["body"]
    )
