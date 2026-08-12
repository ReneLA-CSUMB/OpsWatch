import time
from datetime import datetime

from config import (
    CHECK_INTERVAL,
    REMEDIATION_RETRY_ENABLED,
    REMEDIATION_RETRY_INTERVAL,
    REMEDIATION_MAX_ATTEMPTS
)

from data.database import (
    initialize_database,
    insert_incident,
    update_incident,
    insert_incident_event,
    insert_remediation_event,
    get_incident_events,
    get_remediation_events,
    load_open_incidents
)

from core.incident_manager import IncidentManager
from logger import setup_logger
from services.remediation import (
    remediate_incident,
    get_remediation_action
)
from services.email_notifier import send_incident_notification
from core.monitor import (
    get_system_metrics,
    check_system_health
)


logger = setup_logger()


def handle_email_result(event_type, incident, result):
    """Log the result of an email notification attempt."""

    if result["success"]:
        message = (
            f"EMAIL SENT | "
            f"event={event_type} | "
            f"incident={incident.incident_id}"
        )

        print(message)
        logger.info(message)

    elif result["attempted"]:
        message = (
            f"EMAIL FAILED | "
            f"event={event_type} | "
            f"incident={incident.incident_id} | "
            f"details={result['details']}"
        )

        print(message)
        logger.error(message)


def format_incident_target(incident):
    """Return a human-readable target for non-resource incidents."""

    if incident.incident_type == "process_missing":
        process_name = incident.metric.removeprefix(
            "process:"
        )

        return f"process={process_name}"

    if incident.incident_type == "dns_failure":
        hostname = incident.metric.removeprefix(
            "dns:"
        )

        return f"target={hostname}"

    if incident.incident_type == "network_unreachable":
        target = incident.metric.removeprefix(
            "network:"
        )

        return f"target={target}"

    if incident.incident_type == "log_error":
        log_file = incident.metric.removeprefix(
            "log:"
        )

        return f"log={log_file}"

    return None


def format_incident_details(incident):
    """Format incident-specific details for logs."""

    if incident.incident_type == "log_error":
        log_file = incident.metric.removeprefix(
            "log:"
        )

        return (
            f"log={log_file} | "
            f"matches={int(incident.observed_value)}"
        )

    target = format_incident_target(incident)

    if target is not None:
        return target

    return (
        f"value={incident.observed_value}% | "
        f"threshold={incident.threshold}%"
    )


def format_incident_subject(incident):
    """Format the monitored subject of an incident."""

    target = format_incident_target(incident)

    if target is not None:
        return target

    return f"metric={incident.metric}"


def remediation_failure_reported(incident):
    """Return True if max-attempt failure was already reported."""

    events = get_incident_events(
        incident.incident_id
    )

    return any(
        event["event_type"] == "remediation_exhausted"
        for event in events
    )


def should_retry_remediation(
    incident,
    remediation_events
):
    """
    Return True when an active incident is eligible
    for another automatic remediation attempt.
    """

    if not REMEDIATION_RETRY_ENABLED:
        return False

    if get_remediation_action(incident) is None:
        return False

    attempt_count = len(remediation_events)

    if attempt_count >= REMEDIATION_MAX_ATTEMPTS:
        return False

    # An older/restored incident may have no recorded attempts.
    # In that case, allow an immediate first attempt.
    if not remediation_events:
        return True

    latest_attempt = remediation_events[-1]

    attempted_at = datetime.fromisoformat(
        latest_attempt["attempted_at"]
    )

    elapsed_seconds = (
        datetime.now() - attempted_at
    ).total_seconds()

    return (
        elapsed_seconds
        >= REMEDIATION_RETRY_INTERVAL
    )


def attempt_automatic_remediation(
    incident,
    attempt_number
):
    """
    Run and persist one remediation attempt.

    A successful subprocess launch is recorded as an attempt
    started. It is not considered a confirmed remediation
    success until a later health check resolves the incident.
    """

    remediation_result = remediate_incident(
        incident
    )

    if not remediation_result["attempted"]:
        return remediation_result

    insert_remediation_event(
        remediation_result
    )

    if remediation_result["success"]:
        remediation_message = (
            f"REMEDIATION ATTEMPT STARTED | "
            f"attempt={attempt_number}/"
            f"{REMEDIATION_MAX_ATTEMPTS} | "
            f"incident={incident.incident_id} | "
            f"metric={incident.metric} | "
            f"pid="
            f"{remediation_result.get('process_id')} | "
            f"details="
            f"{remediation_result['details']}"
        )

        print(remediation_message)
        logger.info(remediation_message)

    else:
        remediation_message = (
            f"REMEDIATION ATTEMPT ERROR | "
            f"attempt={attempt_number}/"
            f"{REMEDIATION_MAX_ATTEMPTS} | "
            f"incident={incident.incident_id} | "
            f"metric={incident.metric} | "
            f"details="
            f"{remediation_result['details']}"
        )

        print(remediation_message)
        logger.error(remediation_message)

    return remediation_result


def report_remediation_exhausted(
    incident,
    remediation_events
):
    """
    Send one failure notification after the maximum number
    of remediation attempts has been exhausted and a later
    health check confirms the incident is still active.
    """

    if remediation_failure_reported(incident):
        return

    latest_attempt = remediation_events[-1]

    remediation_result = {
        "attempted": True,
        "success": False,
        "incident_id": incident.incident_id,
        "metric": incident.metric,
        "action": latest_attempt.get("action"),
        "process_id": latest_attempt.get("process_id"),
        "details": (
            f"Automatic remediation failed after "
            f"{len(remediation_events)} attempt(s). "
            f"The incident remains active."
        )
    }

    message = (
        f"REMEDIATION EXHAUSTED | "
        f"incident={incident.incident_id} | "
        f"metric={incident.metric} | "
        f"attempts={len(remediation_events)}"
    )

    print(message)
    logger.error(message)

    email_result = send_incident_notification(
        "remediation_failure",
        incident,
        remediation_result
    )

    handle_email_result(
        "remediation_failure",
        incident,
        email_result
    )

    # Mark the failure notification as handled so it is not
    # sent again on every monitoring cycle.
    insert_incident_event(
        incident,
        "remediation_exhausted"
    )


def send_resolution_notification(incident):
    """
    Send either a remediation-success notification or a
    normal resolved notification.

    If automatic remediation was attempted and the incident
    recovered before retries were exhausted, the recovery is
    treated as a confirmed remediation success.
    """

    remediation_events = get_remediation_events(
        incident.incident_id
    )

    incident_events = get_incident_events(
        incident.incident_id
    )

    remediation_exhausted = any(
        event["event_type"] == "remediation_exhausted"
        for event in incident_events
    )

    successful_attempts = [
        event
        for event in remediation_events
        if event["success"]
    ]

    if successful_attempts and not remediation_exhausted:
        latest_successful_attempt = successful_attempts[-1]

        remediation_result = {
            "attempted": True,
            "success": True,
            "incident_id": incident.incident_id,
            "metric": incident.metric,
            "action": latest_successful_attempt.get("action"),
            "process_id": (
                latest_successful_attempt.get("process_id")
            ),
            "details": (
                f"Incident recovered after "
                f"{len(remediation_events)} automatic "
                f"remediation attempt(s)."
            )
        }

        email_result = send_incident_notification(
            "remediation_success",
            incident,
            remediation_result
        )

        handle_email_result(
            "remediation_success",
            incident,
            email_result
        )

        return

    # No confirmed automatic-remediation success. Send the
    # normal resolved notification instead.
    email_result = send_incident_notification(
        "resolved",
        incident
    )

    handle_email_result(
        "resolved",
        incident,
        email_result
    )


def main():
    initialize_database()

    # Restore incidents that were still open
    # when OpsWatch last stopped.
    open_incidents = load_open_incidents()

    incident_manager = IncidentManager(
        open_incidents
    )

    print("OpsWatch started.")
    print("Press Ctrl+C to stop.\n")

    logger.info("OpsWatch started")

    if open_incidents:
        restore_message = (
            f"Restored {len(open_incidents)} "
            f"open incident(s) from database"
        )

        print(restore_message)
        logger.info(restore_message)

    try:
        while True:
            metrics = get_system_metrics()

            metric_message = (
                f"CPU: {metrics['cpu_percent']}% | "
                f"Memory: {metrics['memory_percent']}% | "
                f"Disk: {metrics['disk_percent']}%"
            )

            print(metric_message)
            logger.info(metric_message)

            # Detect abnormal conditions.
            detected_incidents = check_system_health(
                metrics
            )

            # Determine whether incidents are new,
            # active, or resolved.
            incident_changes = (
                incident_manager.process_incidents(
                    detected_incidents
                )
            )

            # Newly opened incidents.
            for incident in incident_changes["opened"]:

                details = format_incident_details(
                    incident
                )

                message = (
                    f"OPENED | "
                    f"{incident.incident_type} | "
                    f"host={incident.hostname} | "
                    f"{details} | "
                    f"severity={incident.severity} | "
                    f"id={incident.incident_id}"
                )

                print(f"ALERT: {message}")
                logger.warning(message)

                # Save the incident itself.
                insert_incident(incident)

                # Save the opening event.
                insert_incident_event(
                    incident,
                    "opened",
                    incident.timestamp
                )

                email_result = send_incident_notification(
                    "opened",
                    incident
                )

                handle_email_result(
                    "opened",
                    incident,
                    email_result
                )

                # Perform the first automatic remediation
                # attempt immediately for newly opened incidents.
                if get_remediation_action(incident) is not None:
                    attempt_automatic_remediation(
                        incident,
                        1
                    )

            # Existing incidents that remain active.
            for incident in incident_changes["active"]:

                details = format_incident_details(
                    incident
                )

                message = (
                    f"ACTIVE | "
                    f"{incident.incident_type} | "
                    f"host={incident.hostname} | "
                    f"{details} | "
                    f"occurrences="
                    f"{incident.occurrence_count} | "
                    f"id={incident.incident_id}"
                )

                print(message)
                logger.info(message)

                # Update the main incident record.
                update_incident(incident)

                # Save this individual reading/check.
                insert_incident_event(
                    incident,
                    "active",
                    incident.last_updated
                )

                remediation_events = get_remediation_events(
                    incident.incident_id
                )

                # If all attempts were already used, this
                # active health check confirms remediation
                # did not recover the incident.
                if (
                    get_remediation_action(incident) is not None
                    and len(remediation_events)
                    >= REMEDIATION_MAX_ATTEMPTS
                ):
                    report_remediation_exhausted(
                        incident,
                        remediation_events
                    )

                elif should_retry_remediation(
                    incident,
                    remediation_events
                ):
                    attempt_number = (
                        len(remediation_events) + 1
                    )

                    attempt_automatic_remediation(
                        incident,
                        attempt_number
                    )

            # Incidents that have returned to normal.
            for incident in incident_changes["resolved"]:

                subject = format_incident_subject(
                    incident
                )

                message = (
                    f"RESOLVED | "
                    f"{incident.incident_type} | "
                    f"host={incident.hostname} | "
                    f"{subject} | "
                    f"occurrences="
                    f"{incident.occurrence_count} | "
                    f"id={incident.incident_id}"
                )

                print(message)
                logger.info(message)

                # Update the main incident record.
                update_incident(incident)

                # Save the resolution event.
                insert_incident_event(
                    incident,
                    "resolved",
                    incident.resolved_at
                )

                send_resolution_notification(
                    incident
                )

            time.sleep(CHECK_INTERVAL)

    except KeyboardInterrupt:
        print("\nOpsWatch stopped.")
        logger.info("OpsWatch stopped")


if __name__ == "__main__":
    main()
