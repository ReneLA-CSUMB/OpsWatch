import subprocess
import sys
from pathlib import Path

from datetime import datetime

from config import (
    AUTO_REMEDIATION_ENABLED,
    REMEDIATION_ACTIONS,
    REMEDIATION_RETRY_ENABLED,
    REMEDIATION_RETRY_INTERVAL,
    REMEDIATION_MAX_ATTEMPTS
)

from data.database import get_remediation_events


PROJECT_DIRECTORY = (
    Path(__file__).resolve().parents[1]
)


def get_remediation_action(incident):
    """
    Return the approved remediation configuration
    for an incident, if one exists.
    """

    if not AUTO_REMEDIATION_ENABLED:
        return None

    action = REMEDIATION_ACTIONS.get(
        incident.metric
    )

    if action is None:
        return None

    if not action.get("enabled", False):
        return None

    return action


def prepare_command(command):
    """
    Validate and prepare a configured remediation command.

    If the configured executable is 'python', use the same
    Python interpreter that is currently running OpsWatch.
    """

    if not isinstance(command, list):
        raise ValueError(
            "Remediation command must be a list."
        )

    if not command:
        raise ValueError(
            "Remediation command cannot be empty."
        )

    if not all(
        isinstance(argument, str)
        for argument in command
    ):
        raise ValueError(
            "Every remediation command argument "
            "must be a string."
        )

    prepared_command = command.copy()

    if prepared_command[0].lower() == "python":
        prepared_command[0] = sys.executable

    return prepared_command


def remediate_incident(incident):
    """
    Attempt an approved remediation action.

    Returns a dictionary describing the result.
    """

    action = get_remediation_action(
        incident
    )

    if action is None:
        return {
            "attempted": False,
            "success": False,
            "incident_id": incident.incident_id,
            "metric": incident.metric,
            "action": None,
            "details": (
                "No enabled remediation action "
                "is configured for this incident."
            )
        }

    try:
        command = prepare_command(
            action.get("command")
        )

        process = subprocess.Popen(
            command,
            cwd=PROJECT_DIRECTORY,
            shell=False
        )

        return {
            "attempted": True,
            "success": True,
            "incident_id": incident.incident_id,
            "metric": incident.metric,
            "action": " ".join(command),
            "process_id": process.pid,
            "details": (
                "Remediation process started "
                "successfully."
            )
        }

    except (
        OSError,
        ValueError
    ) as error:

        return {
            "attempted": True,
            "success": False,
            "incident_id": incident.incident_id,
            "metric": incident.metric,
            "action": action.get("command"),
            "details": str(error)
        }
    
def should_retry_remediation(incident):
    """
    Return True if an active incident is eligible
    for another automatic remediation attempt.
    """

    if not AUTO_REMEDIATION_ENABLED:
        return False

    if not REMEDIATION_RETRY_ENABLED:
        return False

    # Only retry incidents that have an approved action.
    if get_remediation_action(incident) is None:
        return False

    remediation_events = get_remediation_events(
        incident.incident_id
    )

    # No previous attempts means the normal OPENED
    # handling should perform the first attempt.
    if not remediation_events:
        return False

    # Stop once the maximum number of attempts has been reached.
    if len(remediation_events) >= REMEDIATION_MAX_ATTEMPTS:
        return False

    latest_event = remediation_events[-1]

    attempted_at = datetime.fromisoformat(
        latest_event["attempted_at"]
    )

    elapsed_seconds = (
        datetime.now() - attempted_at
    ).total_seconds()

    return elapsed_seconds >= REMEDIATION_RETRY_INTERVAL