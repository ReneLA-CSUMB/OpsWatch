from collections import Counter
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle,
)
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
    HRFlowable,
)

from data.database import (
    initialize_database,
    get_all_incidents,
    get_open_incidents,
    get_resolved_incidents,
    get_recent_incidents,
    get_incident_with_events,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
REPORT_DIRECTORY = PROJECT_ROOT / "reports"
DEFAULT_INCIDENT_LIMIT = 20


# -----------------------------------------------------------------------------
# Formatting helpers
# -----------------------------------------------------------------------------


def parse_timestamp(timestamp):
    """Convert an ISO timestamp into a datetime object when possible."""

    if not timestamp:
        return None

    if isinstance(timestamp, datetime):
        return timestamp

    try:
        return datetime.fromisoformat(str(timestamp))
    except ValueError:
        return None


def format_timestamp(timestamp):
    """Convert an ISO timestamp into a readable local timestamp."""

    parsed_timestamp = parse_timestamp(timestamp)

    if parsed_timestamp is None:
        return "-" if not timestamp else str(timestamp)

    return parsed_timestamp.strftime("%Y-%m-%d %H:%M:%S")


def format_short_timestamp(timestamp):
    """Return a compact timestamp for timeline tables."""

    parsed_timestamp = parse_timestamp(timestamp)

    if parsed_timestamp is None:
        return "-" if not timestamp else str(timestamp)

    return parsed_timestamp.strftime("%Y-%m-%d %H:%M:%S")


def get_duration_seconds(incident):
    """Return an incident duration in seconds, or None when unavailable."""

    opened_at = parse_timestamp(incident.get("opened_at"))

    if opened_at is None:
        return None

    resolved_at = parse_timestamp(incident.get("resolved_at"))
    end_time = resolved_at or datetime.now()

    return max(0, (end_time - opened_at).total_seconds())


def format_duration(seconds):
    """Convert seconds into a concise human-readable duration."""

    if seconds is None:
        return "-"

    total_seconds = int(round(seconds))
    days, remainder = divmod(total_seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, seconds = divmod(remainder, 60)

    parts = []

    if days:
        parts.append(f"{days}d")

    if hours:
        parts.append(f"{hours}h")

    if minutes:
        parts.append(f"{minutes}m")

    if seconds or not parts:
        parts.append(f"{seconds}s")

    return " ".join(parts[:3])


def format_incident_target(incident):
    """Return a readable target for an incident."""

    metric = incident.get("metric", "")

    prefixes = (
        "process:",
        "dns:",
        "network:",
        "log:",
    )

    for prefix in prefixes:
        if metric.startswith(prefix):
            return metric.removeprefix(prefix)

    return metric


def format_incident_type(incident_type):
    """Convert an internal incident type into a readable label."""

    if not incident_type:
        return "Unknown"

    return str(incident_type).replace("_", " ").title()


def make_paragraph(value, style):
    """Safely convert a value into a ReportLab paragraph."""

    if value is None:
        value = "-"

    return Paragraph(escape(str(value)), style)


def has_event(incident, event_type):
    """Return True when an incident timeline contains an event type."""

    return any(
        event.get("event_type") == event_type
        for event in incident.get("events", [])
    )


def get_incident_outcome(incident):
    """Return a concise description of an incident's final outcome."""

    status = incident.get("status")
    remediation_events = incident.get("remediation_events", [])
    retries_exhausted = has_event(incident, "remediation_exhausted")

    if status == "resolved":
        if retries_exhausted:
            return "Resolved after retry limit was exhausted"

        if remediation_events:
            return "Resolved after automated remediation"

        return "Resolved without automated remediation"

    if retries_exhausted:
        return "Open - remediation retry limit exhausted"

    if remediation_events:
        return "Open - automated remediation attempted"

    return "Open"


def format_event_value(event, incident):
    """Return a meaningful observed value for an incident event."""

    event_type = event.get("event_type")
    incident_type = incident.get("incident_type")
    observed_value = event.get("observed_value")

    if event_type == "remediation_exhausted":
        return "Maximum remediation attempts reached"

    if incident_type == "process_missing":
        return "Running" if event_type == "resolved" else "Not running"

    if incident_type == "dns_failure":
        return "Resolved" if event_type == "resolved" else "Resolution failed"

    if incident_type == "network_unreachable":
        return "Reachable" if event_type == "resolved" else "Unreachable"

    if incident_type == "log_error":
        if event_type == "resolved":
            return "No new matching errors"

        if observed_value is None:
            return "Error detected"

        count = int(observed_value)
        suffix = "match" if count == 1 else "matches"
        return f"{count} {suffix}"

    if incident_type in {
        "high_cpu",
        "high_memory",
        "high_disk_usage",
    }:
        if observed_value is None:
            return "-"

        return f"{observed_value}%"

    if observed_value is None:
        return "-"

    return str(observed_value)


def format_action(incident, remediation_events):
    """Return a portfolio-friendly remediation action description."""

    if not remediation_events:
        return "-"

    if incident.get("incident_type") == "process_missing":
        return f"Restart {format_incident_target(incident)}"

    action = remediation_events[-1].get("action")

    if not action:
        return "Configured remediation action"

    # Avoid exposing a long local interpreter path in the normal report.
    action_text = str(action)
    action_parts = action_text.split()

    for part in reversed(action_parts):
        cleaned_part = part.strip('"\'')

        if cleaned_part.lower().endswith(".py"):
            return f"Run {Path(cleaned_part).name}"

    return "Configured remediation action"


# -----------------------------------------------------------------------------
# Report styling
# -----------------------------------------------------------------------------


def add_page_number(canvas, document):
    """Add a page number to the bottom of each page."""

    canvas.saveState()
    canvas.setFont("Helvetica", 8)

    page_width, _ = document.pagesize

    canvas.drawRightString(
        page_width - 0.5 * inch,
        0.4 * inch,
        f"Page {document.page}",
    )

    canvas.restoreState()


def get_styles():
    """Create and return styles used by the report."""

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="OpsWatchTitle",
            parent=styles["Title"],
            fontSize=20,
            leading=24,
            alignment=TA_CENTER,
            spaceAfter=12,
        )
    )

    styles.add(
        ParagraphStyle(
            name="OpsWatchSection",
            parent=styles["Heading2"],
            fontSize=14,
            leading=17,
            spaceBefore=12,
            spaceAfter=8,
            keepWithNext=True,
        )
    )

    styles.add(
        ParagraphStyle(
            name="OpsWatchIncident",
            parent=styles["Heading3"],
            fontSize=12,
            leading=15,
            spaceBefore=10,
            spaceAfter=6,
            keepWithNext=True,
        )
    )

    styles.add(
        ParagraphStyle(
            name="OpsWatchSubsection",
            parent=styles["Heading4"],
            fontSize=9,
            leading=11,
            spaceBefore=7,
            spaceAfter=4,
            keepWithNext=True,
        )
    )

    styles.add(
        ParagraphStyle(
            name="OpsWatchSmall",
            parent=styles["BodyText"],
            fontSize=8,
            leading=10,
        )
    )

    return styles


def standard_table_style(header=True):
    """Return the common table styling used throughout the report."""

    commands = [
        (
            "GRID",
            (0, 0),
            (-1, -1),
            0.5,
            colors.lightgrey,
        ),
        (
            "VALIGN",
            (0, 0),
            (-1, -1),
            "TOP",
        ),
        (
            "LEFTPADDING",
            (0, 0),
            (-1, -1),
            5,
        ),
        (
            "RIGHTPADDING",
            (0, 0),
            (-1, -1),
            5,
        ),
        (
            "TOPPADDING",
            (0, 0),
            (-1, -1),
            4,
        ),
        (
            "BOTTOMPADDING",
            (0, 0),
            (-1, -1),
            4,
        ),
    ]

    if header:
        commands.extend(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.lightgrey,
                ),
                (
                    "FONTNAME",
                    (0, 0),
                    (-1, 0),
                    "Helvetica-Bold",
                ),
            ]
        )

    return TableStyle(commands)


# -----------------------------------------------------------------------------
# Summary calculations
# -----------------------------------------------------------------------------


def load_incident_details(incidents):
    """Load complete event/remediation details for a list of incidents."""

    incident_details = {}

    for incident in incidents:
        incident_id = incident["incident_id"]
        details = get_incident_with_events(incident_id)

        if details is not None:
            incident_details[incident_id] = details

    return incident_details


def build_summary_statistics(all_incidents, incident_details):
    """Calculate the high-level statistics displayed on page one."""

    total_incidents = len(all_incidents)
    resolved_incidents = [
        incident
        for incident in all_incidents
        if incident.get("status") == "resolved"
    ]
    open_incidents = [
        incident
        for incident in all_incidents
        if incident.get("status") == "open"
    ]

    resolution_rate = (
        (len(resolved_incidents) / total_incidents) * 100
        if total_incidents
        else 0.0
    )

    remediation_attempts = 0
    remediated_incidents = 0
    resolved_after_remediation = 0
    retries_exhausted = 0

    resolved_durations = []
    longest_incident = None
    longest_duration = None

    for incident in all_incidents:
        details = incident_details.get(incident["incident_id"], incident)
        remediation_events = details.get("remediation_events", [])

        if remediation_events:
            remediated_incidents += 1
            remediation_attempts += len(remediation_events)

            if details.get("status") == "resolved":
                resolved_after_remediation += 1

        if has_event(details, "remediation_exhausted"):
            retries_exhausted += 1

        if details.get("status") == "resolved":
            duration = get_duration_seconds(details)

            if duration is not None:
                resolved_durations.append(duration)

                if longest_duration is None or duration > longest_duration:
                    longest_duration = duration
                    longest_incident = details

    average_duration = (
        sum(resolved_durations) / len(resolved_durations)
        if resolved_durations
        else None
    )

    incident_type_counts = Counter(
        incident.get("incident_type", "unknown")
        for incident in all_incidents
    )

    most_common_type = "-"

    if incident_type_counts:
        incident_type, count = incident_type_counts.most_common(1)[0]
        most_common_type = (
            f"{format_incident_type(incident_type)} ({count})"
        )

    longest_description = "-"

    if longest_incident is not None:
        longest_description = (
            f"{format_incident_type(longest_incident.get('incident_type'))} "
            f"- {format_duration(longest_duration)}"
        )

    return {
        "total_incidents": total_incidents,
        "open_incidents": len(open_incidents),
        "resolved_incidents": len(resolved_incidents),
        "resolution_rate": resolution_rate,
        "remediation_attempts": remediation_attempts,
        "remediated_incidents": remediated_incidents,
        "resolved_after_remediation": resolved_after_remediation,
        "retries_exhausted": retries_exhausted,
        "average_resolution_time": average_duration,
        "longest_incident": longest_description,
        "most_common_type": most_common_type,
    }


# -----------------------------------------------------------------------------
# Report tables
# -----------------------------------------------------------------------------


def build_summary_table(summary):
    """Build a more useful operational summary table."""

    data = [
        ["Metric", "Value"],
        ["Total Incidents", str(summary["total_incidents"])],
        ["Open Incidents", str(summary["open_incidents"])],
        ["Resolved Incidents", str(summary["resolved_incidents"])],
        ["Resolution Rate", f"{summary['resolution_rate']:.1f}%"],
        ["Remediation Attempts", str(summary["remediation_attempts"])],
        ["Incidents With Remediation", str(summary["remediated_incidents"])],
        [
            "Resolved After Remediation",
            str(summary["resolved_after_remediation"]),
        ],
        ["Retry Limits Exhausted", str(summary["retries_exhausted"])],
        [
            "Average Resolution Time",
            format_duration(summary["average_resolution_time"]),
        ],
        ["Longest Incident", summary["longest_incident"]],
        ["Most Common Type", summary["most_common_type"]],
    ]

    table = Table(
        data,
        colWidths=[2.6 * inch, 3.7 * inch],
        repeatRows=1,
    )

    table.setStyle(standard_table_style(header=True))

    return table


def build_incident_breakdown_table(all_incidents):
    """Build counts by incident type and status."""

    breakdown = {}

    for incident in all_incidents:
        incident_type = incident.get("incident_type", "unknown")

        if incident_type not in breakdown:
            breakdown[incident_type] = {
                "total": 0,
                "open": 0,
                "resolved": 0,
            }

        breakdown[incident_type]["total"] += 1

        status = incident.get("status")

        if status in breakdown[incident_type]:
            breakdown[incident_type][status] += 1

    rows = [
        ["Incident Type", "Total", "Resolved", "Open"]
    ]

    sorted_breakdown = sorted(
        breakdown.items(),
        key=lambda item: (-item[1]["total"], item[0]),
    )

    for incident_type, counts in sorted_breakdown:
        rows.append(
            [
                format_incident_type(incident_type),
                str(counts["total"]),
                str(counts["resolved"]),
                str(counts["open"]),
            ]
        )

    table = Table(
        rows,
        colWidths=[3.3 * inch, 1.0 * inch, 1.0 * inch, 1.0 * inch],
        repeatRows=1,
    )

    table.setStyle(standard_table_style(header=True))

    return table


def build_incident_details_table(incident, styles):
    """Build the concise details table for one incident."""

    small_style = styles["OpsWatchSmall"]
    duration = format_duration(get_duration_seconds(incident))
    remediation_count = len(incident.get("remediation_events", []))
    outcome = get_incident_outcome(incident)

    data = [
        [
            "Status",
            make_paragraph(incident.get("status"), small_style),
            "Severity",
            make_paragraph(incident.get("severity"), small_style),
        ],
        [
            "Target",
            make_paragraph(format_incident_target(incident), small_style),
            "Occurrences",
            make_paragraph(incident.get("occurrence_count", 0), small_style),
        ],
        [
            "Opened",
            make_paragraph(format_timestamp(incident.get("opened_at")), small_style),
            "Resolved",
            make_paragraph(format_timestamp(incident.get("resolved_at")), small_style),
        ],
        [
            "Duration",
            make_paragraph(duration, small_style),
            "Remediation",
            make_paragraph(
                f"{remediation_count} attempt(s)" if remediation_count else "None",
                small_style,
            ),
        ],
        [
            "Outcome",
            make_paragraph(outcome, small_style),
            "Host",
            make_paragraph(incident.get("hostname"), small_style),
        ],
        [
            "Incident ID",
            make_paragraph(incident.get("incident_id"), small_style),
            "",
            "",
        ],
    ]

    table = Table(
        data,
        colWidths=[
            0.9 * inch,
            2.25 * inch,
            0.9 * inch,
            2.25 * inch,
        ],
    )

    table.setStyle(
        TableStyle(
            [
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("SPAN", (1, 5), (3, 5)),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )

    return table


def compress_event_timeline(events, incident):
    """
    Compress repeated ACTIVE events while preserving meaningful state changes.

    Consecutive ACTIVE checks become one summary row so long-running incidents
    do not consume pages of nearly identical data.
    """

    compressed = []
    active_group = []

    def flush_active_group():
        if not active_group:
            return

        count = len(active_group)
        start_timestamp = active_group[0].get("timestamp")
        end_timestamp = active_group[-1].get("timestamp")

        values = [
            event.get("observed_value")
            for event in active_group
            if event.get("observed_value") is not None
        ]

        if incident.get("incident_type") in {
            "high_cpu",
            "high_memory",
            "high_disk_usage",
        } and values:
            minimum_value = min(values)
            maximum_value = max(values)

            if minimum_value == maximum_value:
                observed = f"{minimum_value}%"
            else:
                observed = f"{minimum_value}% - {maximum_value}%"
        else:
            observed = f"Condition remained unhealthy ({count} checks)"

        if count == 1:
            timestamp_text = format_short_timestamp(start_timestamp)
        else:
            start_text = format_short_timestamp(start_timestamp)
            end_text = format_short_timestamp(end_timestamp)
            timestamp_text = f"{start_text} - {end_text}"

        compressed.append(
            {
                "label": f"Active checks ({count})",
                "observed": observed,
                "timestamp": timestamp_text,
            }
        )

        active_group.clear()

    for event in events:
        event_type = event.get("event_type")

        if event_type == "active":
            active_group.append(event)
            continue

        flush_active_group()

        labels = {
            "opened": "Incident opened",
            "resolved": "Incident resolved",
            "remediation_exhausted": "Remediation retry limit exhausted",
        }

        compressed.append(
            {
                "label": labels.get(
                    event_type,
                    str(event_type).replace("_", " ").title(),
                ),
                "observed": format_event_value(event, incident),
                "timestamp": format_short_timestamp(event.get("timestamp")),
            }
        )

    flush_active_group()

    return compressed


def build_event_summary_table(events, incident, styles):
    """Build a compact event timeline that collapses repeated ACTIVE checks."""

    small_style = styles["OpsWatchSmall"]
    compressed_events = compress_event_timeline(events, incident)

    data = [["Event", "Observation", "Timestamp"]]

    for event in compressed_events:
        data.append(
            [
                make_paragraph(event["label"], small_style),
                make_paragraph(event["observed"], small_style),
                make_paragraph(event["timestamp"], small_style),
            ]
        )

    table = Table(
        data,
        colWidths=[2.0 * inch, 2.2 * inch, 2.1 * inch],
        repeatRows=1,
    )

    table.setStyle(standard_table_style(header=True))

    return table


def build_remediation_summary_table(incident, styles):
    """Build a concise summary of all remediation attempts for an incident."""

    remediation_events = incident.get("remediation_events", [])

    if not remediation_events:
        return None

    small_style = styles["OpsWatchSmall"]
    launch_successes = sum(
        1
        for event in remediation_events
        if event.get("success")
    )
    launch_failures = len(remediation_events) - launch_successes
    retries_exhausted = has_event(incident, "remediation_exhausted")

    data = [
        ["Metric", "Value"],
        ["Attempts", str(len(remediation_events))],
        ["Commands Launched", str(launch_successes)],
        ["Launch Failures", str(launch_failures)],
        [
            "First Attempt",
            format_timestamp(remediation_events[0].get("attempted_at")),
        ],
        [
            "Last Attempt",
            format_timestamp(remediation_events[-1].get("attempted_at")),
        ],
        ["Retry Limit Exhausted", "Yes" if retries_exhausted else "No"],
        ["Final Outcome", make_paragraph(get_incident_outcome(incident), small_style)],
        ["Action", make_paragraph(format_action(incident, remediation_events), small_style)],
    ]

    table = Table(
        data,
        colWidths=[1.8 * inch, 4.5 * inch],
        repeatRows=1,
    )

    table.setStyle(standard_table_style(header=True))

    return table


def build_remediation_attempt_table(incident, styles):
    """Build a compact audit table for individual remediation attempts."""

    remediation_events = incident.get("remediation_events", [])

    if not remediation_events:
        return None

    small_style = styles["OpsWatchSmall"]
    data = [["Attempt", "Command Launch", "Attempted At", "PID"]]

    for attempt_number, remediation in enumerate(remediation_events, start=1):
        data.append(
            [
                str(attempt_number),
                "Successful" if remediation.get("success") else "Failed",
                make_paragraph(
                    format_timestamp(remediation.get("attempted_at")),
                    small_style,
                ),
                str(remediation.get("process_id") or "-"),
            ]
        )

    table = Table(
        data,
        colWidths=[0.8 * inch, 1.7 * inch, 2.6 * inch, 1.2 * inch],
        repeatRows=1,
    )

    table.setStyle(standard_table_style(header=True))

    return table


# -----------------------------------------------------------------------------
# Report generation
# -----------------------------------------------------------------------------


def generate_report(incident_limit=DEFAULT_INCIDENT_LIMIT, output_path=None):
    """Generate an OpsWatch PDF incident report and return its path."""

    initialize_database()

    REPORT_DIRECTORY.mkdir(parents=True, exist_ok=True)

    if output_path is None:
        timestamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        output_path = REPORT_DIRECTORY / f"OpsWatch_Report_{timestamp}.pdf"
    else:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

    all_incidents = get_all_incidents()

    # Keep these calls because they are useful database-level checks and make
    # the report generator reflect the same query layer used by the API.
    get_open_incidents()
    get_resolved_incidents()

    recent_incidents = get_recent_incidents(incident_limit)
    incident_details = load_incident_details(all_incidents)
    summary = build_summary_statistics(all_incidents, incident_details)

    styles = get_styles()

    document = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.65 * inch,
        title="OpsWatch Incident Report",
        author="OpsWatch",
    )

    story = []

    # -------------------------------------------------------------------------
    # Header
    # -------------------------------------------------------------------------

    story.append(
        Paragraph(
            "OpsWatch Incident Report",
            styles["OpsWatchTitle"],
        )
    )

    story.append(
        Paragraph(
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            styles["BodyText"],
        )
    )

    story.append(Spacer(1, 0.16 * inch))

    # -------------------------------------------------------------------------
    # Operational summary
    # -------------------------------------------------------------------------

    story.append(
        Paragraph(
            "System Summary",
            styles["OpsWatchSection"],
        )
    )

    story.append(build_summary_table(summary))

    story.append(
        Paragraph(
            "Incident Breakdown",
            styles["OpsWatchSection"],
        )
    )

    story.append(build_incident_breakdown_table(all_incidents))

    story.append(Spacer(1, 0.18 * inch))

    # -------------------------------------------------------------------------
    # Recent incidents
    # -------------------------------------------------------------------------

    story.append(
        Paragraph(
            f"Recent Incidents (Last {incident_limit})",
            styles["OpsWatchSection"],
        )
    )

    if not recent_incidents:
        story.append(
            Paragraph(
                "No incidents have been recorded.",
                styles["BodyText"],
            )
        )

    for index, incident in enumerate(recent_incidents, start=1):
        incident_id = incident["incident_id"]
        details = incident_details.get(incident_id)

        if details is None:
            continue

        incident_type = details.get("incident_type", "unknown")
        incident_heading = (
            f"{index}. {escape(format_incident_type(incident_type))}"
        )

        # Keep the heading with the small details table so headings are not
        # stranded at the bottom of a page.
        story.append(
            KeepTogether(
                [
                    Paragraph(
                        incident_heading,
                        styles["OpsWatchIncident"],
                    ),
                    build_incident_details_table(details, styles),
                ]
            )
        )

        events = details.get("events", [])

        if events:
            story.append(
                Paragraph(
                    "Event Summary",
                    styles["OpsWatchSubsection"],
                )
            )

            story.append(
                build_event_summary_table(
                    events,
                    details,
                    styles,
                )
            )

        remediation_events = details.get("remediation_events", [])

        if remediation_events:
            story.append(
                Paragraph(
                    "Automated Remediation",
                    styles["OpsWatchSubsection"],
                )
            )

            story.append(
                build_remediation_summary_table(
                    details,
                    styles,
                )
            )

            story.append(Spacer(1, 0.06 * inch))

            story.append(
                build_remediation_attempt_table(
                    details,
                    styles,
                )
            )

        # Only add separation BETWEEN incidents. Avoiding a trailing Spacer is
        # important because a spacer by itself can spill onto a blank last page.
        if index < len(recent_incidents):
            story.append(
                HRFlowable(
                    width="100%",
                    thickness=0.5,
                    color=colors.lightgrey,
                    spaceBefore=8,
                    spaceAfter=8,
                )
            )

    document.build(
        story,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number,
    )

    return output_path


def main():
    """Generate a report when this module is run directly."""

    print("Generating OpsWatch incident report...")

    report_path = generate_report()

    print("\nReport created successfully:")
    print(report_path)


if __name__ == "__main__":
    main()
