import json
import os
import platform
from typing import Literal

import anthropic
from anthropic import Anthropic
from pydantic import (
    BaseModel,
    ValidationError
)

from config import (
    CLAUDE_ANALYSIS_ENABLED,
    CLAUDE_MODEL,
    CLAUDE_MAX_TOKENS,
    CLAUDE_TIMEOUT_SECONDS
)

from data.database import (
    initialize_database,
    get_incident_with_events,
    get_cached_incident_analysis,
    insert_incident_analysis
)


API_KEY_ENVIRONMENT_VARIABLE = (
    "ANTHROPIC_API_KEY"
)


# ---------------------------------------------------------------------
# Structured Claude response
# ---------------------------------------------------------------------


class LikelyCause(BaseModel):
    cause: str
    confidence: Literal[
        "low",
        "medium",
        "high"
    ]


class IncidentAnalysis(BaseModel):
    summary: str

    likely_causes: list[LikelyCause]

    evidence: list[str]

    remediation_assessment: str

    recommended_steps: list[str]

    confidence: Literal[
        "low",
        "medium",
        "high"
    ]

    root_cause_confirmed: bool

    requires_human_attention: bool


# ---------------------------------------------------------------------
# Prompt
# ---------------------------------------------------------------------


SYSTEM_PROMPT = """
You are the incident-analysis component of OpsWatch,
an automated IT monitoring and incident response system.

Analyze only the incident evidence provided to you.

Rules:

1. Clearly distinguish observed evidence from possible causes.

2. Never claim a root cause is confirmed unless the supplied
   evidence actually proves it.

3. A remediation record with success=true means the configured
   remediation command launched successfully. It does NOT prove
   that the remediation fixed the incident.

4. An incident becoming resolved after remediation is evidence
   of recovery, but does not automatically prove remediation
   caused that recovery.

5. Do not invent logs, errors, system behavior, commands,
   configuration, or events that were not supplied.

6. You may recommend troubleshooting actions, but you cannot
   perform actions and must never claim that you executed one.

7. Prefer practical troubleshooting recommendations that an
   IT administrator could reasonably perform.

8. Keep the analysis concise and operationally useful.

9. Tailor troubleshooting recommendations to the operating system
   and environment supplied in the incident context. Do not recommend
   platform-specific tools that do not apply to that environment.

10. The opswatch_capabilities section describes functionality that
    already exists and is currently enabled. Do not recommend
    implementing, adding, or setting up any listed capability.

11. OpsWatch already verifies incident recovery through subsequent
    monitoring checks after remediation. A remediation command launch
    is not treated as recovery. Do not recommend adding this behavior
    unless the supplied evidence shows that the monitoring verification
    itself is inadequate.

12. OpsWatch already sends a failure notification when automatic
    remediation reaches its maximum number of attempts. Do not
    recommend adding remediation-exhaustion alerting.

13. In OpsWatch, a resolved event means the current monitoring
    cycle no longer detected the abnormal condition. Resolution
    is health-check based and is not caused by a timeout.

14. The observed_value stored on a resolved event may represent
    the last abnormal observation. Do not interpret that stored
    value as evidence that the incident was still unhealthy after
    OpsWatch marked it resolved.

15. Treat each state_description supplied in the event history as
    the authoritative explanation of what that OpsWatch event means.
"""


# ---------------------------------------------------------------------
# Incident preparation
# ---------------------------------------------------------------------


def format_target(incident):
    """
    Return a readable incident target.
    """

    metric = incident.get(
        "metric",
        ""
    )

    prefixes = (
        "process:",
        "dns:",
        "network:",
        "log:"
    )

    for prefix in prefixes:
        if metric.startswith(prefix):
            return metric.removeprefix(
                prefix
            )

    return metric


def describe_event_state(
    event,
    incident
):
    """
    Explain what an incident event means in OpsWatch terms.

    This prevents downstream analysis from treating a stored
    observed_value on a RESOLVED event as proof that the
    abnormal condition was still present.
    """

    event_type = event.get(
        "event_type"
    )

    incident_type = incident.get(
        "incident_type"
    )

    observed_value = event.get(
        "observed_value"
    )

    if event_type == "resolved":
        return (
            "The current monitoring cycle returned to a healthy "
            "state. The abnormal condition was no longer detected."
        )

    if event_type == "remediation_exhausted":
        return (
            "The maximum number of automatic remediation attempts "
            "was reached while the incident remained active."
        )

    if incident_type == "process_missing":
        return (
            "The monitored process was not running."
        )

    if incident_type == "dns_failure":
        return (
            "The configured hostname could not be resolved."
        )

    if incident_type == "network_unreachable":
        return (
            "The configured network target was unreachable."
        )

    if incident_type == "log_error":
        if observed_value is None:
            return (
                "One or more configured error patterns were "
                "detected in newly read log entries."
            )

        count = int(
            observed_value
        )

        suffix = (
            "match"
            if count == 1
            else "matches"
        )

        return (
            f"{count} configured error-pattern {suffix} "
            "were detected in newly read log entries."
        )

    if incident_type in {
        "high_cpu",
        "high_memory",
        "high_disk_usage"
    }:
        return (
            f"The monitored resource value was "
            f"{observed_value}% and met or exceeded "
            "the configured threshold."
        )

    return (
        f"The abnormal condition remained present. "
        f"Stored observed value: {observed_value}."
    )


def summarize_active_events(
    active_events,
    incident
):
    """
    Convert consecutive ACTIVE events into
    one compact semantic summary.
    """

    if not active_events:
        return None

    first_event = active_events[0]
    last_event = active_events[-1]

    summary = {
        "event_type": "active_checks",

        "state_description": (
            "The abnormal condition remained present across "
            f"{len(active_events)} consecutive monitoring checks."
        ),

        "check_count": len(
            active_events
        ),

        "first_check": first_event.get(
            "timestamp"
        ),

        "last_check": last_event.get(
            "timestamp"
        )
    }

    incident_type = incident.get(
        "incident_type"
    )

    if incident_type in {
        "high_cpu",
        "high_memory",
        "high_disk_usage"
    }:
        values = [
            event.get("observed_value")
            for event in active_events
            if event.get(
                "observed_value"
            ) is not None
        ]

        if values:
            summary[
                "minimum_observed_value"
            ] = min(values)

            summary[
                "maximum_observed_value"
            ] = max(values)

    return summary


def compress_events(
    events,
    incident
):
    """
    Compress repeated ACTIVE events while preserving
    meaningful state changes and OpsWatch semantics.
    """

    compressed_events = []

    active_events = []

    def flush_active_events():
        if not active_events:
            return

        summary = summarize_active_events(
            active_events,
            incident
        )

        compressed_events.append(
            summary
        )

        active_events.clear()

    for event in events:

        event_type = event.get(
            "event_type"
        )

        if event_type == "active":
            active_events.append(
                event
            )

            continue

        flush_active_events()

        compressed_event = {
            "event_type":
                event_type,

            "state_description":
                describe_event_state(
                    event,
                    incident
                ),

            "timestamp":
                event.get(
                    "timestamp"
                )
        }

        # Preserve the database value for audit context, but make
        # its meaning explicit for resolved events.
        if event_type == "resolved":
            compressed_event[
                "last_abnormal_observed_value"
            ] = event.get(
                "observed_value"
            )

            compressed_event[
                "observed_value_note"
            ] = (
                "This stored value may reflect the last abnormal "
                "observation and does not override the healthy "
                "resolved state."
            )

        else:
            compressed_event[
                "observed_value"
            ] = event.get(
                "observed_value"
            )

        compressed_events.append(
            compressed_event
        )

    flush_active_events()

    return compressed_events

def prepare_remediation_events(
    remediation_events
):
    """
    Prepare remediation history for Claude.

    Avoid exposing unnecessary local filesystem
    details such as the full virtualenv path.
    """

    prepared_events = []

    for attempt_number, event in enumerate(
        remediation_events,
        start=1
    ):

        prepared_events.append(
            {
                "attempt":
                    attempt_number,

                "command_launched":
                    bool(
                        event.get(
                            "success"
                        )
                    ),

                "process_id":
                    event.get(
                        "process_id"
                    ),

                "attempted_at":
                    event.get(
                        "attempted_at"
                    ),

                "details":
                    event.get(
                        "details"
                    )
            }
        )

    return prepared_events


def prepare_incident_context(
    incident
):
    """
    Create the structured incident information
    that will be sent to Claude.
    """

    return {
        "environment": {
            "operating_system":
                platform.system(),

            "operating_system_version":
                platform.version(),

            "platform":
                platform.platform()
        },

        "opswatch_capabilities": {
            "automatic_remediation": (
                "Enabled. Only explicitly allowlisted remediation "
                "actions may be executed."
            ),

            "remediation_retries": (
                "Enabled. Active incidents can be retried after a "
                "configured cooldown until the maximum attempt count "
                "is reached."
            ),

            "post_remediation_health_verification": (
                "Enabled. Recovery is determined by subsequent "
                "monitoring checks. A successful command launch alone "
                "never marks an incident resolved."
            ),

            "remediation_exhaustion_notification": (
                "Enabled. OpsWatch sends a failure notification after "
                "the maximum automatic remediation attempts are "
                "exhausted."
            ),

            "incident_email_notifications": (
                "Enabled for configured incident lifecycle events."
            ),

            "pdf_incident_reporting": (
                "Enabled."
            )
        },

        "incident": {
            "incident_id":
                incident.get(
                    "incident_id"
                ),

            "hostname":
                incident.get(
                    "hostname"
                ),

            "incident_type":
                incident.get(
                    "incident_type"
                ),

            "target":
                format_target(
                    incident
                ),

            "metric":
                incident.get(
                    "metric"
                ),

            "observed_value":
                incident.get(
                    "observed_value"
                ),

            "threshold":
                incident.get(
                    "threshold"
                ),

            "severity":
                incident.get(
                    "severity"
                ),

            "status":
                incident.get(
                    "status"
                ),

            "opened_at":
                incident.get(
                    "opened_at"
                ),

            "last_updated":
                incident.get(
                    "last_updated"
                ),

            "resolved_at":
                incident.get(
                    "resolved_at"
                ),

            "occurrence_count":
                incident.get(
                    "occurrence_count"
                )
        },

        "event_history":
            compress_events(
                incident.get(
                    "events",
                    []
                ),
                incident
            ),

        "remediation_history":
            prepare_remediation_events(
                incident.get(
                    "remediation_events",
                    []
                )
            )
    }


# ---------------------------------------------------------------------
# Claude analysis
# ---------------------------------------------------------------------


def analyze_incident(
    incident_id,
    force_refresh=False
):
    """
    Analyze one OpsWatch incident.

    Saved analyses are reused when the incident has not changed
    and the configured Claude model is the same.

    Set force_refresh=True to request and save a new analysis
    even when a matching saved analysis already exists.
    """

    initialize_database()

    incident = get_incident_with_events(
        incident_id
    )

    if incident is None:
        return {
            "success": False,
            "incident_id": incident_id,
            "analysis": None,
            "saved": False,
            "cached": False,
            "details":
                "Incident was not found."
        }

    incident_last_updated = (
        incident.get("last_updated")
    )

    if not force_refresh:
        cached_analysis = (
            get_cached_incident_analysis(
                incident_id=incident_id,
                model=CLAUDE_MODEL,
                incident_last_updated=(
                    incident_last_updated
                )
            )
        )

        if cached_analysis is not None:
            return {
                "success": True,
                "incident_id": incident_id,
                "analysis_id":
                    cached_analysis[
                        "analysis_id"
                    ],
                "model":
                    cached_analysis[
                        "model"
                    ],
                "request_id":
                    cached_analysis.get(
                        "request_id"
                    ),
                "analysis":
                    cached_analysis[
                        "analysis"
                    ],
                "saved": True,
                "cached": True,
                "created_at":
                    cached_analysis[
                        "created_at"
                    ],
                "details": (
                    "Loaded saved incident analysis "
                    "from the database."
                )
            }

    if not CLAUDE_ANALYSIS_ENABLED:
        return {
            "success": False,
            "incident_id": incident_id,
            "analysis": None,
            "saved": False,
            "cached": False,
            "details":
                "Claude incident analysis is disabled."
        }

    if not os.getenv(
        API_KEY_ENVIRONMENT_VARIABLE
    ):
        return {
            "success": False,
            "incident_id": incident_id,
            "analysis": None,
            "saved": False,
            "cached": False,
            "details": (
                f"{API_KEY_ENVIRONMENT_VARIABLE} "
                "environment variable is not set."
            )
        }

    incident_context = (
        prepare_incident_context(
            incident
        )
    )

    client = Anthropic(
        timeout=CLAUDE_TIMEOUT_SECONDS
    )

    try:
        response = client.messages.parse(
            model=CLAUDE_MODEL,

            max_tokens=(
                CLAUDE_MAX_TOKENS
            ),

            system=SYSTEM_PROMPT,

            messages=[
                {
                    "role": "user",
                    "content": (
                        "Analyze the following "
                        "OpsWatch incident.\n\n"
                        + json.dumps(
                            incident_context,
                            indent=2
                        )
                    )
                }
            ],

            output_format=(
                IncidentAnalysis
            )
        )

    except anthropic.APIConnectionError as error:
        return {
            "success": False,
            "incident_id": incident_id,
            "analysis": None,
            "saved": False,
            "cached": False,
            "details": (
                "Could not connect to "
                f"the Claude API: {error}"
            )
        }

    except anthropic.RateLimitError as error:
        return {
            "success": False,
            "incident_id": incident_id,
            "analysis": None,
            "saved": False,
            "cached": False,
            "details": (
                "Claude API rate limit "
                f"was reached: {error}"
            )
        }

    except anthropic.APIStatusError as error:
        return {
            "success": False,
            "incident_id": incident_id,
            "analysis": None,
            "saved": False,
            "cached": False,
            "details": (
                "Claude API returned "
                f"HTTP {error.status_code}: "
                f"{error}"
            )
        }

    except ValidationError as error:
        return {
            "success": False,
            "incident_id": incident_id,
            "analysis": None,
            "saved": False,
            "cached": False,
            "details": (
                "Claude returned an incomplete or invalid "
                "structured response. The response was not "
                "saved. Try increasing CLAUDE_MAX_TOKENS. "
                f"Error: {error}"
            )
        }

    analysis = response.parsed_output

    if analysis is None:
        return {
            "success": False,
            "incident_id": incident_id,
            "analysis": None,
            "saved": False,
            "cached": False,
            "details": (
                "Claude did not return "
                "a structured analysis."
            )
        }

    analysis_data = (
        analysis.model_dump()
    )

    analysis_id = insert_incident_analysis(
        incident_id=incident_id,
        model=CLAUDE_MODEL,
        request_id=response._request_id,
        analysis=analysis_data,
        incident_last_updated=(
            incident_last_updated
        )
    )

    return {
        "success": True,
        "incident_id": incident_id,
        "analysis_id": analysis_id,
        "model": CLAUDE_MODEL,
        "request_id":
            response._request_id,
        "analysis":
            analysis_data,
        "saved": True,
        "cached": False,
        "details": (
            "Incident analysis completed "
            "and was saved successfully."
        )
    }
