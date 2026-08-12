from datetime import datetime
from pathlib import Path

from reportlab.platypus import Table

import reporting.report_generator as report_generator


INCIDENT_ID = "report-test-incident-001"


def make_incident(
    *,
    incident_id=INCIDENT_ID,
    incident_type="process_missing",
    metric="process:demo_service.py",
    status="resolved",
    opened_at="2026-08-11T18:00:00",
    resolved_at="2026-08-11T18:05:00",
    occurrence_count=3,
    events=None,
    remediation_events=None
):
    """Return a representative database-style incident dictionary."""

    if events is None:
        events = [
            {
                "event_type": "opened",
                "observed_value": 0,
                "timestamp": opened_at
            },
            {
                "event_type": "active",
                "observed_value": 0,
                "timestamp": "2026-08-11T18:01:00"
            },
            {
                "event_type": "resolved",
                "observed_value": 0,
                "timestamp": resolved_at
            }
        ]

    if remediation_events is None:
        remediation_events = []

    return {
        "incident_id": incident_id,
        "hostname": "TestHost",
        "incident_type": incident_type,
        "metric": metric,
        "observed_value": 0,
        "threshold": 1,
        "severity": "warning",
        "status": status,
        "opened_at": opened_at,
        "last_updated": resolved_at or opened_at,
        "resolved_at": resolved_at,
        "occurrence_count": occurrence_count,
        "events": events,
        "remediation_events": remediation_events
    }


def test_parse_timestamp_accepts_iso_string_and_datetime():
    timestamp = "2026-08-11T18:00:00"

    parsed = report_generator.parse_timestamp(
        timestamp
    )

    assert parsed == datetime(
        2026,
        8,
        11,
        18,
        0,
        0
    )

    existing = datetime(
        2026,
        8,
        11,
        19,
        0,
        0
    )

    assert (
        report_generator.parse_timestamp(
            existing
        )
        is existing
    )


def test_parse_timestamp_handles_missing_and_invalid_values():
    assert (
        report_generator.parse_timestamp(
            None
        )
        is None
    )

    assert (
        report_generator.parse_timestamp(
            "not-a-timestamp"
        )
        is None
    )


def test_format_timestamp_handles_valid_and_invalid_values():
    assert (
        report_generator.format_timestamp(
            "2026-08-11T18:00:00"
        )
        == "2026-08-11 18:00:00"
    )

    assert (
        report_generator.format_timestamp(
            None
        )
        == "-"
    )

    assert (
        report_generator.format_timestamp(
            "bad-value"
        )
        == "bad-value"
    )


def test_format_duration_handles_common_ranges():
    assert (
        report_generator.format_duration(
            None
        )
        == "-"
    )

    assert (
        report_generator.format_duration(
            0
        )
        == "0s"
    )

    assert (
        report_generator.format_duration(
            65
        )
        == "1m 5s"
    )

    assert (
        report_generator.format_duration(
            3665
        )
        == "1h 1m 5s"
    )

    assert (
        report_generator.format_duration(
            90061
        )
        == "1d 1h 1m"
    )


def test_get_duration_seconds_uses_opened_and_resolved_times():
    incident = make_incident(
        opened_at="2026-08-11T18:00:00",
        resolved_at="2026-08-11T18:05:30"
    )

    assert (
        report_generator.get_duration_seconds(
            incident
        )
        == 330
    )


def test_get_duration_seconds_returns_none_without_open_time():
    incident = make_incident()
    incident["opened_at"] = None

    assert (
        report_generator.get_duration_seconds(
            incident
        )
        is None
    )


def test_format_incident_target_strips_known_prefixes():
    cases = [
        (
            "process:demo_service.py",
            "demo_service.py"
        ),
        (
            "dns:example.com",
            "example.com"
        ),
        (
            "network:1.1.1.1:443",
            "1.1.1.1:443"
        ),
        (
            "log:demo_app.log",
            "demo_app.log"
        ),
        (
            "cpu_percent",
            "cpu_percent"
        )
    ]

    for metric, expected in cases:
        incident = make_incident(
            metric=metric
        )

        assert (
            report_generator
            .format_incident_target(
                incident
            )
            == expected
        )


def test_format_incident_type_creates_readable_label():
    assert (
        report_generator
        .format_incident_type(
            "high_disk_usage"
        )
        == "High Disk Usage"
    )

    assert (
        report_generator
        .format_incident_type(
            None
        )
        == "Unknown"
    )


def test_has_event_detects_event_type():
    incident = make_incident(
        events=[
            {
                "event_type": "opened"
            },
            {
                "event_type":
                    "remediation_exhausted"
            }
        ]
    )

    assert (
        report_generator.has_event(
            incident,
            "remediation_exhausted"
        )
        is True
    )

    assert (
        report_generator.has_event(
            incident,
            "resolved"
        )
        is False
    )


def test_get_incident_outcome_distinguishes_major_states():
    resolved_no_remediation = (
        make_incident()
    )

    assert (
        report_generator
        .get_incident_outcome(
            resolved_no_remediation
        )
        == (
            "Resolved without "
            "automated remediation"
        )
    )

    open_with_remediation = (
        make_incident(
            status="open",
            resolved_at=None,
            remediation_events=[
                {
                    "success": True
                }
            ]
        )
    )

    assert (
        report_generator
        .get_incident_outcome(
            open_with_remediation
        )
        == (
            "Open - automated "
            "remediation attempted"
        )
    )

    exhausted = make_incident(
        status="open",
        resolved_at=None,
        events=[
            {
                "event_type":
                    "remediation_exhausted"
            }
        ],
        remediation_events=[
            {
                "success": True
            }
        ]
    )

    assert (
        report_generator
        .get_incident_outcome(
            exhausted
        )
        == (
            "Open - remediation "
            "retry limit exhausted"
        )
    )


def test_format_event_value_uses_health_semantics():
    process_incident = make_incident()

    assert (
        report_generator.format_event_value(
            {
                "event_type": "active",
                "observed_value": 0
            },
            process_incident
        )
        == "Not running"
    )

    assert (
        report_generator.format_event_value(
            {
                "event_type": "resolved",
                "observed_value": 0
            },
            process_incident
        )
        == "Running"
    )

    log_incident = make_incident(
        incident_type="log_error",
        metric="log:demo_app.log"
    )

    assert (
        report_generator.format_event_value(
            {
                "event_type": "active",
                "observed_value": 2
            },
            log_incident
        )
        == "2 matches"
    )

    assert (
        report_generator.format_event_value(
            {
                "event_type": "resolved",
                "observed_value": 2
            },
            log_incident
        )
        == "No new matching errors"
    )


def test_compress_event_timeline_groups_consecutive_active_checks():
    incident = make_incident(
        incident_type="high_cpu",
        metric="cpu_percent"
    )

    events = [
        {
            "event_type": "opened",
            "observed_value": 85,
            "timestamp":
                "2026-08-11T18:00:00"
        },
        {
            "event_type": "active",
            "observed_value": 90,
            "timestamp":
                "2026-08-11T18:01:00"
        },
        {
            "event_type": "active",
            "observed_value": 95,
            "timestamp":
                "2026-08-11T18:02:00"
        },
        {
            "event_type": "resolved",
            "observed_value": 95,
            "timestamp":
                "2026-08-11T18:03:00"
        }
    ]

    compressed = (
        report_generator
        .compress_event_timeline(
            events,
            incident
        )
    )

    assert len(compressed) == 3

    active = compressed[1]

    assert (
        active["label"]
        == "Active checks (2)"
    )

    assert (
        active["observed"]
        == "90% - 95%"
    )

    assert (
        "2026-08-11 18:01:00"
        in active["timestamp"]
    )

    assert (
        "2026-08-11 18:02:00"
        in active["timestamp"]
    )


def test_compress_event_timeline_describes_nonresource_active_group():
    incident = make_incident()

    events = [
        {
            "event_type": "active",
            "observed_value": 0,
            "timestamp":
                "2026-08-11T18:01:00"
        },
        {
            "event_type": "active",
            "observed_value": 0,
            "timestamp":
                "2026-08-11T18:02:00"
        }
    ]

    compressed = (
        report_generator
        .compress_event_timeline(
            events,
            incident
        )
    )

    assert len(compressed) == 1
    assert (
        compressed[0]["observed"]
        == (
            "Condition remained "
            "unhealthy (2 checks)"
        )
    )


def test_build_summary_statistics_counts_incidents_and_remediation():
    first = make_incident(
        incident_id="incident-1",
        incident_type="process_missing",
        opened_at="2026-08-11T18:00:00",
        resolved_at="2026-08-11T18:05:00",
        remediation_events=[
            {
                "success": True,
                "attempted_at":
                    "2026-08-11T18:00:10"
            }
        ]
    )

    second = make_incident(
        incident_id="incident-2",
        incident_type="high_cpu",
        metric="cpu_percent",
        status="open",
        opened_at="2026-08-11T19:00:00",
        resolved_at=None,
        events=[
            {
                "event_type": "opened",
                "timestamp":
                    "2026-08-11T19:00:00"
            },
            {
                "event_type":
                    "remediation_exhausted",
                "timestamp":
                    "2026-08-11T19:03:00"
            }
        ],
        remediation_events=[
            {
                "success": True,
                "attempted_at":
                    "2026-08-11T19:00:10"
            },
            {
                "success": True,
                "attempted_at":
                    "2026-08-11T19:01:00"
            },
            {
                "success": False,
                "attempted_at":
                    "2026-08-11T19:02:00"
            }
        ]
    )

    incidents = [
        first,
        second
    ]

    details = {
        "incident-1": first,
        "incident-2": second
    }

    summary = (
        report_generator
        .build_summary_statistics(
            incidents,
            details
        )
    )

    assert (
        summary["total_incidents"]
        == 2
    )

    assert (
        summary["resolved_incidents"]
        == 1
    )

    assert (
        summary["open_incidents"]
        == 1
    )

    assert (
        summary["resolution_rate"]
        == 50.0
    )

    assert (
        summary["remediation_attempts"]
        == 4
    )

    assert (
        summary["remediated_incidents"]
        == 2
    )

    assert (
        summary["resolved_after_remediation"]
        == 1
    )

    assert (
        summary["retries_exhausted"]
        == 1
    )

    assert (
        summary["average_resolution_time"]
        == 300
    )


def test_load_incident_details_skips_missing_records(
    monkeypatch
):
    incidents = [
        {
            "incident_id": "one"
        },
        {
            "incident_id": "two"
        }
    ]

    monkeypatch.setattr(
        report_generator,
        "get_incident_with_events",
        lambda incident_id: (
            {
                "incident_id": "one"
            }
            if incident_id == "one"
            else None
        )
    )

    details = (
        report_generator
        .load_incident_details(
            incidents
        )
    )

    assert details == {
        "one": {
            "incident_id": "one"
        }
    }


def test_report_table_builders_return_reportlab_tables():
    incident = make_incident(
        remediation_events=[
            {
                "success": True,
                "attempted_at":
                    "2026-08-11T18:00:10",
                "action":
                    "python demos/demo_service.py",
                "process_id": 1234
            }
        ]
    )

    styles = report_generator.get_styles()

    summary = (
        report_generator
        .build_summary_statistics(
            [incident],
            {
                INCIDENT_ID: incident
            }
        )
    )

    assert isinstance(
        report_generator
        .build_summary_table(
            summary
        ),
        Table
    )

    assert isinstance(
        report_generator
        .build_incident_breakdown_table(
            [incident]
        ),
        Table
    )

    assert isinstance(
        report_generator
        .build_incident_details_table(
            incident,
            styles
        ),
        Table
    )

    assert isinstance(
        report_generator
        .build_event_summary_table(
            incident["events"],
            incident,
            styles
        ),
        Table
    )

    assert isinstance(
        report_generator
        .build_remediation_summary_table(
            incident,
            styles
        ),
        Table
    )

    assert isinstance(
        report_generator
        .build_remediation_attempt_table(
            incident,
            styles
        ),
        Table
    )


def test_remediation_tables_return_none_without_attempts():
    incident = make_incident(
        remediation_events=[]
    )

    styles = report_generator.get_styles()

    assert (
        report_generator
        .build_remediation_summary_table(
            incident,
            styles
        )
        is None
    )

    assert (
        report_generator
        .build_remediation_attempt_table(
            incident,
            styles
        )
        is None
    )


def install_report_database_mocks(
    monkeypatch,
    incidents
):
    """Replace database reads with deterministic in-memory data."""

    details_by_id = {
        incident["incident_id"]:
            incident
        for incident in incidents
    }

    monkeypatch.setattr(
        report_generator,
        "initialize_database",
        lambda: None
    )

    monkeypatch.setattr(
        report_generator,
        "get_all_incidents",
        lambda: incidents
    )

    monkeypatch.setattr(
        report_generator,
        "get_open_incidents",
        lambda: [
            incident
            for incident in incidents
            if incident["status"]
            == "open"
        ]
    )

    monkeypatch.setattr(
        report_generator,
        "get_resolved_incidents",
        lambda: [
            incident
            for incident in incidents
            if incident["status"]
            == "resolved"
        ]
    )

    monkeypatch.setattr(
        report_generator,
        "get_recent_incidents",
        lambda limit: incidents[:limit]
    )

    monkeypatch.setattr(
        report_generator,
        "get_incident_with_events",
        lambda incident_id: (
            details_by_id.get(
                incident_id
            )
        )
    )


def test_generate_report_creates_nonempty_pdf(
    tmp_path,
    monkeypatch
):
    incident = make_incident(
        remediation_events=[
            {
                "success": True,
                "attempted_at":
                    "2026-08-11T18:00:10",
                "action":
                    "python demos/demo_service.py",
                "process_id": 1234
            }
        ]
    )

    install_report_database_mocks(
        monkeypatch,
        [
            incident
        ]
    )

    output_path = (
        tmp_path
        / "nested"
        / "opswatch_test_report.pdf"
    )

    result = (
        report_generator.generate_report(
            incident_limit=20,
            output_path=output_path
        )
    )

    assert result == output_path
    assert output_path.exists()
    assert output_path.is_file()
    assert output_path.stat().st_size > 0

    with output_path.open(
        "rb"
    ) as file:
        assert (
            file.read(5)
            == b"%PDF-"
        )


def test_generate_report_handles_empty_database(
    tmp_path,
    monkeypatch
):
    install_report_database_mocks(
        monkeypatch,
        []
    )

    output_path = (
        tmp_path
        / "empty_report.pdf"
    )

    result = (
        report_generator.generate_report(
            output_path=output_path
        )
    )

    assert result == output_path
    assert output_path.exists()
    assert output_path.stat().st_size > 0


def test_generate_report_uses_default_report_directory(
    tmp_path,
    monkeypatch
):
    install_report_database_mocks(
        monkeypatch,
        []
    )

    monkeypatch.setattr(
        report_generator,
        "REPORT_DIRECTORY",
        tmp_path
    )

    result = (
        report_generator.generate_report()
    )

    assert result.parent == tmp_path
    assert (
        result.name.startswith(
            "OpsWatch_Report_"
        )
    )
    assert result.suffix == ".pdf"
    assert result.exists()
