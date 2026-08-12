from types import SimpleNamespace

import psutil

import core.monitor as monitor


class FakeProcess:
    """Simple psutil.Process stand-in for process detection tests."""

    def __init__(
        self,
        name,
        cmdline
    ):
        self.info = {
            "name": name,
            "cmdline": cmdline
        }


class InaccessibleProcess:
    """Process object that raises an access error when inspected."""

    @property
    def info(self):
        raise psutil.AccessDenied()


def test_get_system_metrics(
    monkeypatch
):
    monkeypatch.setattr(
        monitor.psutil,
        "cpu_percent",
        lambda interval=1: 42.5
    )

    monkeypatch.setattr(
        monitor.psutil,
        "virtual_memory",
        lambda: SimpleNamespace(
            percent=61.0
        )
    )

    received = {}

    def fake_disk_usage(path):
        received["path"] = path

        return SimpleNamespace(
            percent=72.5
        )

    monkeypatch.setattr(
        monitor.psutil,
        "disk_usage",
        fake_disk_usage
    )

    metrics = monitor.get_system_metrics()

    assert metrics == {
        "cpu_percent": 42.5,
        "memory_percent": 61.0,
        "disk_percent": 72.5
    }

    assert received["path"] == "C:\\"


def test_is_process_running_matches_executable(
    monkeypatch
):
    monkeypatch.setattr(
        monitor.psutil,
        "process_iter",
        lambda attributes: [
            FakeProcess(
                "demo_service.py",
                []
            )
        ]
    )

    assert (
        monitor.is_process_running(
            "demo_service.py"
        )
        is True
    )


def test_is_process_running_matches_script_path(
    monkeypatch
):
    monkeypatch.setattr(
        monitor.psutil,
        "process_iter",
        lambda attributes: [
            FakeProcess(
                "python.exe",
                [
                    "python",
                    "demos/demo_service.py"
                ]
            )
        ]
    )

    assert (
        monitor.is_process_running(
            "demo_service.py"
        )
        is True
    )


def test_is_process_running_matches_python_module(
    monkeypatch
):
    monkeypatch.setattr(
        monitor.psutil,
        "process_iter",
        lambda attributes: [
            FakeProcess(
                "python.exe",
                [
                    "python",
                    "-m",
                    "demos.demo_service"
                ]
            )
        ]
    )

    assert (
        monitor.is_process_running(
            "demo_service.py"
        )
        is True
    )


def test_is_process_running_ignores_inaccessible_processes(
    monkeypatch
):
    monkeypatch.setattr(
        monitor.psutil,
        "process_iter",
        lambda attributes: [
            InaccessibleProcess(),
            FakeProcess(
                "unrelated.exe",
                [
                    "unrelated.exe"
                ]
            )
        ]
    )

    assert (
        monitor.is_process_running(
            "demo_service.py"
        )
        is False
    )


def test_check_process_health_creates_missing_process_incident(
    monkeypatch
):
    monkeypatch.setattr(
        monitor,
        "MONITORED_PROCESSES",
        [
            "demo_service.py"
        ]
    )

    monkeypatch.setattr(
        monitor,
        "is_process_running",
        lambda process_identifier: False
    )

    incidents = (
        monitor.check_process_health()
    )

    assert len(incidents) == 1

    incident = incidents[0]

    assert (
        incident.incident_type
        == "process_missing"
    )
    assert (
        incident.metric
        == "process:demo_service.py"
    )
    assert incident.observed_value == 0
    assert incident.threshold == 1
    assert incident.severity == "warning"


def test_check_process_health_returns_empty_when_running(
    monkeypatch
):
    monkeypatch.setattr(
        monitor,
        "MONITORED_PROCESSES",
        [
            "demo_service.py"
        ]
    )

    monkeypatch.setattr(
        monitor,
        "is_process_running",
        lambda process_identifier: True
    )

    assert (
        monitor.check_process_health()
        == []
    )


def test_can_resolve_hostname_returns_true(
    monkeypatch
):
    monkeypatch.setattr(
        monitor.socket,
        "getaddrinfo",
        lambda hostname, port: [
            ("fake",)
        ]
    )

    assert (
        monitor.can_resolve_hostname(
            "example.com"
        )
        is True
    )


def test_can_resolve_hostname_returns_false_on_dns_error(
    monkeypatch
):
    def fail_dns(
        hostname,
        port
    ):
        raise monitor.socket.gaierror()

    monkeypatch.setattr(
        monitor.socket,
        "getaddrinfo",
        fail_dns
    )

    assert (
        monitor.can_resolve_hostname(
            "example.com"
        )
        is False
    )


def test_check_dns_health_creates_incident_for_failed_target(
    monkeypatch
):
    monkeypatch.setattr(
        monitor,
        "DNS_TARGETS",
        [
            "good.example",
            "bad.example"
        ]
    )

    monkeypatch.setattr(
        monitor,
        "can_resolve_hostname",
        lambda hostname: (
            hostname == "good.example"
        )
    )

    incidents = monitor.check_dns_health()

    assert len(incidents) == 1

    incident = incidents[0]

    assert (
        incident.incident_type
        == "dns_failure"
    )
    assert (
        incident.metric
        == "dns:bad.example"
    )
    assert incident.observed_value == 0
    assert incident.threshold == 1


def test_can_connect_to_target_uses_configured_timeout(
    monkeypatch
):
    received = {}

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(
            self,
            exc_type,
            exc_value,
            traceback
        ):
            return False

    def fake_create_connection(
        target,
        timeout
    ):
        received["target"] = target
        received["timeout"] = timeout

        return FakeConnection()

    monkeypatch.setattr(
        monitor.socket,
        "create_connection",
        fake_create_connection
    )

    assert (
        monitor.can_connect_to_target(
            "1.1.1.1",
            443
        )
        is True
    )

    assert received["target"] == (
        "1.1.1.1",
        443
    )
    assert (
        received["timeout"]
        == monitor.NETWORK_TIMEOUT
    )


def test_can_connect_to_target_returns_false_on_os_error(
    monkeypatch
):
    def fail_connection(
        target,
        timeout
    ):
        raise OSError(
            "Connection failed"
        )

    monkeypatch.setattr(
        monitor.socket,
        "create_connection",
        fail_connection
    )

    assert (
        monitor.can_connect_to_target(
            "1.1.1.1",
            443
        )
        is False
    )


def test_check_network_health_creates_incident_for_failed_target(
    monkeypatch
):
    monkeypatch.setattr(
        monitor,
        "NETWORK_TARGETS",
        [
            ("1.1.1.1", 443),
            ("10.0.0.1", 9999)
        ]
    )

    monkeypatch.setattr(
        monitor,
        "can_connect_to_target",
        lambda host, port: (
            host == "1.1.1.1"
        )
    )

    incidents = (
        monitor.check_network_health()
    )

    assert len(incidents) == 1

    incident = incidents[0]

    assert (
        incident.incident_type
        == "network_unreachable"
    )
    assert (
        incident.metric
        == "network:10.0.0.1:9999"
    )
    assert incident.observed_value == 0
    assert incident.threshold == 1


def test_check_log_health_groups_matches_by_file(
    monkeypatch
):
    monkeypatch.setattr(
        monitor.log_monitor,
        "check_logs",
        lambda: [
            {
                "log_file": "app.log",
                "pattern": "ERROR"
            },
            {
                "log_file": "app.log",
                "pattern": "CRITICAL"
            },
            {
                "log_file": "other.log",
                "pattern": "ERROR"
            }
        ]
    )

    incidents = monitor.check_log_health()

    assert len(incidents) == 2

    by_metric = {
        incident.metric: incident
        for incident in incidents
    }

    app_incident = (
        by_metric["log:app.log"]
    )

    other_incident = (
        by_metric["log:other.log"]
    )

    assert (
        app_incident.incident_type
        == "log_error"
    )
    assert (
        app_incident.observed_value
        == 2
    )
    assert app_incident.threshold == 1

    assert (
        other_incident.observed_value
        == 1
    )


def test_check_log_health_returns_empty_when_no_matches(
    monkeypatch
):
    monkeypatch.setattr(
        monitor.log_monitor,
        "check_logs",
        lambda: []
    )

    assert (
        monitor.check_log_health()
        == []
    )


def test_check_system_health_creates_resource_incidents_at_thresholds(
    monkeypatch
):
    monkeypatch.setattr(
        monitor,
        "check_process_health",
        lambda: []
    )

    monkeypatch.setattr(
        monitor,
        "check_dns_health",
        lambda: []
    )

    monkeypatch.setattr(
        monitor,
        "check_network_health",
        lambda: []
    )

    monkeypatch.setattr(
        monitor,
        "check_log_health",
        lambda: []
    )

    metrics = {
        "cpu_percent":
            monitor.CPU_THRESHOLD,
        "memory_percent":
            monitor.MEMORY_THRESHOLD,
        "disk_percent":
            monitor.DISK_THRESHOLD
    }

    incidents = monitor.check_system_health(
        metrics
    )

    assert len(incidents) == 3

    by_type = {
        incident.incident_type: incident
        for incident in incidents
    }

    assert (
        by_type["high_cpu"].metric
        == "cpu_percent"
    )

    assert (
        by_type["high_memory"].metric
        == "memory_percent"
    )

    assert (
        by_type["high_disk_usage"].metric
        == "disk_percent"
    )


def test_check_system_health_ignores_resources_below_threshold(
    monkeypatch
):
    monkeypatch.setattr(
        monitor,
        "check_process_health",
        lambda: []
    )

    monkeypatch.setattr(
        monitor,
        "check_dns_health",
        lambda: []
    )

    monkeypatch.setattr(
        monitor,
        "check_network_health",
        lambda: []
    )

    monkeypatch.setattr(
        monitor,
        "check_log_health",
        lambda: []
    )

    metrics = {
        "cpu_percent":
            monitor.CPU_THRESHOLD - 1,
        "memory_percent":
            monitor.MEMORY_THRESHOLD - 1,
        "disk_percent":
            monitor.DISK_THRESHOLD - 1
    }

    assert (
        monitor.check_system_health(
            metrics
        )
        == []
    )


def test_check_system_health_combines_all_monitor_sources(
    monkeypatch
):
    process_incident = monitor.Incident(
        incident_type="process_missing",
        metric="process:test.py",
        observed_value=0,
        threshold=1,
        severity="warning"
    )

    dns_incident = monitor.Incident(
        incident_type="dns_failure",
        metric="dns:test.example",
        observed_value=0,
        threshold=1,
        severity="warning"
    )

    network_incident = monitor.Incident(
        incident_type="network_unreachable",
        metric="network:127.0.0.1:9999",
        observed_value=0,
        threshold=1,
        severity="warning"
    )

    log_incident = monitor.Incident(
        incident_type="log_error",
        metric="log:test.log",
        observed_value=1,
        threshold=1,
        severity="warning"
    )

    monkeypatch.setattr(
        monitor,
        "check_process_health",
        lambda: [
            process_incident
        ]
    )

    monkeypatch.setattr(
        monitor,
        "check_dns_health",
        lambda: [
            dns_incident
        ]
    )

    monkeypatch.setattr(
        monitor,
        "check_network_health",
        lambda: [
            network_incident
        ]
    )

    monkeypatch.setattr(
        monitor,
        "check_log_health",
        lambda: [
            log_incident
        ]
    )

    metrics = {
        "cpu_percent": 0,
        "memory_percent": 0,
        "disk_percent": 0
    }

    incidents = monitor.check_system_health(
        metrics
    )

    assert incidents == [
        process_incident,
        dns_incident,
        network_incident,
        log_incident
    ]
