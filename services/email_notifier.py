import os
import smtplib
from email.message import EmailMessage

from config import (
    EMAIL_NOTIFICATIONS_ENABLED,
    EMAIL_SMTP_HOST,
    EMAIL_SMTP_PORT,
    EMAIL_SENDER,
    EMAIL_RECIPIENTS,
    EMAIL_NOTIFY_ON_OPEN,
    EMAIL_NOTIFY_ON_RESOLVED,
    EMAIL_NOTIFY_ON_REMEDIATION_SUCCESS,
    EMAIL_NOTIFY_ON_REMEDIATION_FAILURE
)


PASSWORD_ENVIRONMENT_VARIABLE = (
    "OPSWATCH_EMAIL_PASSWORD"
)


def get_email_password():
    """
    Retrieve the email password from an
    environment variable.
    """

    password = os.getenv(
        PASSWORD_ENVIRONMENT_VARIABLE
    )

    if not password:
        raise RuntimeError(
            f"{PASSWORD_ENVIRONMENT_VARIABLE} "
            "environment variable is not set."
        )

    return password


def should_send_notification(event_type):
    """
    Check whether email notifications are enabled
    for a particular OpsWatch event.
    """

    if not EMAIL_NOTIFICATIONS_ENABLED:
        return False

    notification_settings = {
        "opened": EMAIL_NOTIFY_ON_OPEN,
        "resolved": EMAIL_NOTIFY_ON_RESOLVED,
        "remediation_success":
            EMAIL_NOTIFY_ON_REMEDIATION_SUCCESS,
        "remediation_failure":
            EMAIL_NOTIFY_ON_REMEDIATION_FAILURE
    }

    return notification_settings.get(
        event_type,
        False
    )


def format_incident_target(incident):
    """
    Return a readable description of the
    resource involved in an incident.
    """

    if incident.incident_type == "process_missing":
        return incident.metric.removeprefix(
            "process:"
        )

    if incident.incident_type == "dns_failure":
        return incident.metric.removeprefix(
            "dns:"
        )

    if incident.incident_type == "network_unreachable":
        return incident.metric.removeprefix(
            "network:"
        )

    if incident.incident_type == "log_error":
        return incident.metric.removeprefix(
            "log:"
        )

    return incident.metric


def build_subject(event_type, incident):
    """
    Build the subject line for an OpsWatch email.
    """

    event_labels = {
        "opened": "Incident Opened",
        "resolved": "Incident Resolved",
        "remediation_success":
            "Remediation Successful",
        "remediation_failure":
            "Remediation Failed"
    }

    event_label = event_labels.get(
        event_type,
        "OpsWatch Notification"
    )

    return (
        f"[OpsWatch] {event_label}: "
        f"{incident.incident_type}"
    )


def build_body(
    event_type,
    incident,
    remediation_result=None
):
    """
    Build the plain-text body for an
    OpsWatch notification.
    """

    target = format_incident_target(
        incident
    )

    lines = [
        "OpsWatch Notification",
        "",
        f"Event: {event_type}",
        f"Incident ID: {incident.incident_id}",
        f"Host: {incident.hostname}",
        f"Type: {incident.incident_type}",
        f"Target: {target}",
        f"Severity: {incident.severity}",
        f"Status: {incident.status}",
        f"Occurrences: {incident.occurrence_count}",
        f"Opened: {incident.timestamp.isoformat()}"
    ]

    if incident.resolved_at is not None:
        lines.append(
            "Resolved: "
            f"{incident.resolved_at.isoformat()}"
        )

    if remediation_result is not None:
        lines.extend(
            [
                "",
                "Remediation",
                f"Attempted: "
                f"{remediation_result.get('attempted')}",
                f"Success: "
                f"{remediation_result.get('success')}",
                f"Action: "
                f"{remediation_result.get('action')}",
                f"Process ID: "
                f"{remediation_result.get('process_id')}",
                f"Details: "
                f"{remediation_result.get('details')}"
            ]
        )

    return "\n".join(lines)


def send_email(subject, body):
    """
    Send an email using the configured SMTP server.

    Returns a structured result instead of allowing
    email errors to crash OpsWatch.
    """

    if not EMAIL_NOTIFICATIONS_ENABLED:
        return {
            "attempted": False,
            "success": False,
            "details": (
                "Email notifications are disabled."
            )
        }

    if not EMAIL_SENDER:
        return {
            "attempted": False,
            "success": False,
            "details": (
                "EMAIL_SENDER is not configured."
            )
        }

    if not EMAIL_RECIPIENTS:
        return {
            "attempted": False,
            "success": False,
            "details": (
                "No email recipients are configured."
            )
        }

    try:
        password = get_email_password()

        message = EmailMessage()

        message["From"] = EMAIL_SENDER
        message["To"] = ", ".join(
            EMAIL_RECIPIENTS
        )
        message["Subject"] = subject

        message.set_content(body)

        with smtplib.SMTP(
            EMAIL_SMTP_HOST,
            EMAIL_SMTP_PORT,
            timeout=10
        ) as smtp:

            smtp.ehlo()

            smtp.starttls()

            smtp.ehlo()

            smtp.login(
                EMAIL_SENDER,
                password
            )

            smtp.send_message(
                message
            )

        return {
            "attempted": True,
            "success": True,
            "details": (
                "Email notification sent "
                "successfully."
            )
        }

    except (
        OSError,
        smtplib.SMTPException,
        RuntimeError
    ) as error:

        return {
            "attempted": True,
            "success": False,
            "details": str(error)
        }


def send_incident_notification(
    event_type,
    incident,
    remediation_result=None
):
    """
    Send an email for an OpsWatch incident event.
    """

    if not should_send_notification(
        event_type
    ):
        return {
            "attempted": False,
            "success": False,
            "details": (
                f"Notifications for "
                f"'{event_type}' are disabled."
            )
        }

    subject = build_subject(
        event_type,
        incident
    )

    body = build_body(
        event_type,
        incident,
        remediation_result
    )

    return send_email(
        subject,
        body
    )