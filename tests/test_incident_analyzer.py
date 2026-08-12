from types import SimpleNamespace

import pytest

import services.incident_analyzer as analyzer


INCIDENT_ID = "test-incident-001"
LAST_UPDATED = "2026-08-11T18:30:00"

SAMPLE_INCIDENT = {
    "incident_id": INCIDENT_ID,
    "hostname": "TestHost",
    "incident_type": "process_missing",
    "metric": "process:demo_service.py",
    "observed_value": 0.0,
    "threshold": 1.0,
    "severity": "high",
    "status": "resolved",
    "opened_at": "2026-08-11T18:29:00",
    "last_updated": LAST_UPDATED,
    "resolved_at": "2026-08-11T18:30:00",
    "occurrence_count": 2,
    "events": [
        {
            "event_type": "opened",
            "observed_value": 0.0,
            "timestamp": "2026-08-11T18:29:00"
        },
        {
            "event_type": "active",
            "observed_value": 0.0,
            "timestamp": "2026-08-11T18:29:10"
        },
        {
            "event_type": "resolved",
            "observed_value": 0.0,
            "timestamp": "2026-08-11T18:30:00"
        }
    ],
    "remediation_events": []
}


def make_analysis():
    """Return a valid structured Claude analysis."""

    return analyzer.IncidentAnalysis(
        summary="The monitored process stopped and later recovered.",
        likely_causes=[
            analyzer.LikelyCause(
                cause="The process may have stopped unexpectedly.",
                confidence="medium"
            )
        ],
        evidence=[
            "The process was reported as missing."
        ],
        remediation_assessment=(
            "No causal claim can be made from the supplied evidence."
        ),
        recommended_steps=[
            "Review the application logs."
        ],
        confidence="medium",
        root_cause_confirmed=False,
        requires_human_attention=True
    )


def install_fake_claude(
    monkeypatch,
    parsed_output
):
    """
    Replace the Anthropic client with a local fake.

    Returns a list containing the keyword arguments supplied
    to messages.parse() so the tests can inspect the request.
    """

    parse_calls = []

    class FakeMessages:
        def parse(self, **kwargs):
            parse_calls.append(kwargs)

            return SimpleNamespace(
                parsed_output=parsed_output,
                _request_id="req_test_001"
            )

    class FakeAnthropic:
        def __init__(self, timeout):
            self.timeout = timeout
            self.messages = FakeMessages()

    monkeypatch.setattr(
        analyzer,
        "Anthropic",
        FakeAnthropic
    )

    return parse_calls


def install_common_database_mocks(
    monkeypatch,
    incident=SAMPLE_INCIDENT,
    cached_analysis=None
):
    """Install safe database mocks used by analyzer unit tests."""

    monkeypatch.setattr(
        analyzer,
        "initialize_database",
        lambda: None
    )

    monkeypatch.setattr(
        analyzer,
        "get_incident_with_events",
        lambda incident_id: (
            incident
            if incident_id == INCIDENT_ID
            else None
        )
    )

    monkeypatch.setattr(
        analyzer,
        "get_cached_incident_analysis",
        lambda **kwargs: cached_analysis
    )


def test_missing_incident_returns_failure(
    monkeypatch
):
    monkeypatch.setattr(
        analyzer,
        "initialize_database",
        lambda: None
    )

    monkeypatch.setattr(
        analyzer,
        "get_incident_with_events",
        lambda incident_id: None
    )

    result = analyzer.analyze_incident(
        "does-not-exist"
    )

    assert result["success"] is False
    assert result["analysis"] is None
    assert result["saved"] is False
    assert result["cached"] is False
    assert result["details"] == "Incident was not found."


def test_cached_analysis_is_reused_without_claude(
    monkeypatch
):
    cached = {
        "analysis_id": 7,
        "incident_id": INCIDENT_ID,
        "model": analyzer.CLAUDE_MODEL,
        "request_id": "req_original",
        "analysis": {
            "summary": "Previously saved analysis."
        },
        "incident_last_updated": LAST_UPDATED,
        "created_at": "2026-08-11T18:31:00"
    }

    install_common_database_mocks(
        monkeypatch,
        cached_analysis=cached
    )

    # A cached analysis should not require an API key.
    monkeypatch.delenv(
        analyzer.API_KEY_ENVIRONMENT_VARIABLE,
        raising=False
    )

    def fail_if_claude_is_created(*args, **kwargs):
        raise AssertionError(
            "Claude should not be called for a cached analysis."
        )

    monkeypatch.setattr(
        analyzer,
        "Anthropic",
        fail_if_claude_is_created
    )

    result = analyzer.analyze_incident(
        INCIDENT_ID
    )

    assert result["success"] is True
    assert result["saved"] is True
    assert result["cached"] is True
    assert result["analysis_id"] == 7
    assert result["request_id"] == "req_original"
    assert result["analysis"] == cached["analysis"]


def test_missing_api_key_returns_failure_when_not_cached(
    monkeypatch
):
    install_common_database_mocks(
        monkeypatch,
        cached_analysis=None
    )

    monkeypatch.delenv(
        analyzer.API_KEY_ENVIRONMENT_VARIABLE,
        raising=False
    )

    result = analyzer.analyze_incident(
        INCIDENT_ID
    )

    assert result["success"] is False
    assert result["saved"] is False
    assert result["cached"] is False
    assert (
        "ANTHROPIC_API_KEY environment variable is not set"
        in result["details"]
    )


def test_new_analysis_calls_claude_and_is_saved(
    monkeypatch
):
    install_common_database_mocks(
        monkeypatch,
        cached_analysis=None
    )

    monkeypatch.setenv(
        analyzer.API_KEY_ENVIRONMENT_VARIABLE,
        "fake-test-key"
    )

    structured_analysis = make_analysis()

    parse_calls = install_fake_claude(
        monkeypatch,
        structured_analysis
    )

    saved = {}

    def fake_insert_incident_analysis(**kwargs):
        saved.update(kwargs)
        return 42

    monkeypatch.setattr(
        analyzer,
        "insert_incident_analysis",
        fake_insert_incident_analysis
    )

    result = analyzer.analyze_incident(
        INCIDENT_ID
    )

    assert result["success"] is True
    assert result["saved"] is True
    assert result["cached"] is False
    assert result["analysis_id"] == 42
    assert result["request_id"] == "req_test_001"

    assert len(parse_calls) == 1

    assert saved["incident_id"] == INCIDENT_ID
    assert saved["model"] == analyzer.CLAUDE_MODEL
    assert saved["request_id"] == "req_test_001"
    assert saved["incident_last_updated"] == LAST_UPDATED
    assert (
        saved["analysis"]["summary"]
        == structured_analysis.summary
    )


def test_force_refresh_bypasses_saved_cache(
    monkeypatch
):
    monkeypatch.setattr(
        analyzer,
        "initialize_database",
        lambda: None
    )

    monkeypatch.setattr(
        analyzer,
        "get_incident_with_events",
        lambda incident_id: SAMPLE_INCIDENT
    )

    def fail_if_cache_is_checked(**kwargs):
        raise AssertionError(
            "Cache should be bypassed when force_refresh=True."
        )

    monkeypatch.setattr(
        analyzer,
        "get_cached_incident_analysis",
        fail_if_cache_is_checked
    )

    monkeypatch.setenv(
        analyzer.API_KEY_ENVIRONMENT_VARIABLE,
        "fake-test-key"
    )

    parse_calls = install_fake_claude(
        monkeypatch,
        make_analysis()
    )

    monkeypatch.setattr(
        analyzer,
        "insert_incident_analysis",
        lambda **kwargs: 99
    )

    result = analyzer.analyze_incident(
        INCIDENT_ID,
        force_refresh=True
    )

    assert result["success"] is True
    assert result["cached"] is False
    assert result["analysis_id"] == 99
    assert len(parse_calls) == 1


def test_missing_structured_output_is_not_saved(
    monkeypatch
):
    install_common_database_mocks(
        monkeypatch,
        cached_analysis=None
    )

    monkeypatch.setenv(
        analyzer.API_KEY_ENVIRONMENT_VARIABLE,
        "fake-test-key"
    )

    install_fake_claude(
        monkeypatch,
        parsed_output=None
    )

    def fail_if_saved(**kwargs):
        raise AssertionError(
            "An empty Claude response must not be saved."
        )

    monkeypatch.setattr(
        analyzer,
        "insert_incident_analysis",
        fail_if_saved
    )

    result = analyzer.analyze_incident(
        INCIDENT_ID
    )

    assert result["success"] is False
    assert result["analysis"] is None
    assert result["saved"] is False
    assert result["cached"] is False


def test_invalid_structured_output_is_handled_cleanly(
    monkeypatch
):
    install_common_database_mocks(
        monkeypatch,
        cached_analysis=None
    )

    monkeypatch.setenv(
        analyzer.API_KEY_ENVIRONMENT_VARIABLE,
        "fake-test-key"
    )

    with pytest.raises(
        analyzer.ValidationError
    ) as captured:
        analyzer.IncidentAnalysis.model_validate(
            {}
        )

    validation_error = captured.value

    class FakeMessages:
        def parse(self, **kwargs):
            raise validation_error

    class FakeAnthropic:
        def __init__(self, timeout):
            self.messages = FakeMessages()

    monkeypatch.setattr(
        analyzer,
        "Anthropic",
        FakeAnthropic
    )

    def fail_if_saved(**kwargs):
        raise AssertionError(
            "Invalid structured output must not be saved."
        )

    monkeypatch.setattr(
        analyzer,
        "insert_incident_analysis",
        fail_if_saved
    )

    result = analyzer.analyze_incident(
        INCIDENT_ID
    )

    assert result["success"] is False
    assert result["analysis"] is None
    assert result["saved"] is False
    assert result["cached"] is False
    assert (
        "incomplete or invalid structured response"
        in result["details"]
    )


def test_resolved_event_context_preserves_semantics():
    context = analyzer.prepare_incident_context(
        SAMPLE_INCIDENT
    )

    assert "environment" in context
    assert "opswatch_capabilities" in context

    resolved_events = [
        event
        for event in context["event_history"]
        if event["event_type"] == "resolved"
    ]

    assert len(resolved_events) == 1

    resolved = resolved_events[0]

    assert (
        resolved["last_abnormal_observed_value"]
        == 0.0
    )

    assert (
        "healthy"
        in resolved["state_description"].lower()
    )

    assert (
        "does not override"
        in resolved["observed_value_note"].lower()
    )
