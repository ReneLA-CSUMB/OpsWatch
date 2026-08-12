import socket

import psutil

from config import (
    CPU_THRESHOLD,
    MEMORY_THRESHOLD,
    DISK_THRESHOLD,
    MONITORED_PROCESSES,
    DNS_TARGETS,
    NETWORK_TARGETS,
    NETWORK_TIMEOUT
)

from core.incident import Incident
from services.log_monitor import LogMonitor


# Keep one LogMonitor instance alive for the lifetime of OpsWatch.
# This allows it to remember how far it has already read in each log.
log_monitor = LogMonitor()


def get_system_metrics():
    """Collect current system resource usage."""

    metrics = {
        "cpu_percent": psutil.cpu_percent(interval=1),
        "memory_percent": psutil.virtual_memory().percent,
        "disk_percent": psutil.disk_usage("C:\\").percent
    }

    return metrics


def is_process_running(process_identifier):
    """
    Check whether a process, Python script, or Python module
    is currently running.

    Supports examples such as:
        python demos/demo_service.py
        python -m demos.demo_service
    """

    target = process_identifier.lower()

    # demo_service.py -> demo_service
    module_name = target

    if module_name.endswith(".py"):
        module_name = module_name[:-3]

    for process in psutil.process_iter(
        ["name", "cmdline"]
    ):
        try:
            process_name = (
                process.info["name"] or ""
            ).lower()

            command_line = [
                str(argument).lower()
                for argument in (
                    process.info["cmdline"] or []
                )
            ]

            # Direct executable match.
            if process_name == target:
                return True

            # Script-path match:
            # python demos/demo_service.py
            if any(
                target in argument
                for argument in command_line
            ):
                return True

            # Python module match:
            # python -m demos.demo_service
            if "-m" in command_line:
                module_index = (
                    command_line.index("-m") + 1
                )

                if module_index < len(command_line):
                    running_module = (
                        command_line[module_index]
                    )

                    if (
                        running_module == module_name
                        or running_module.endswith(
                            f".{module_name}"
                        )
                    ):
                        return True

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    return False


def check_process_health():
    """Check whether required processes are running."""

    incidents = []

    for process_identifier in MONITORED_PROCESSES:
        if not is_process_running(process_identifier):
            incidents.append(
                Incident(
                    incident_type="process_missing",
                    metric=f"process:{process_identifier}",
                    observed_value=0,
                    threshold=1,
                    severity="warning"
                )
            )

    return incidents


def can_resolve_hostname(hostname):
    """Return True if a hostname can be resolved through DNS."""

    try:
        socket.getaddrinfo(hostname, None)
        return True

    except socket.gaierror:
        return False


def check_dns_health():
    """Check whether configured DNS targets can be resolved."""

    incidents = []

    for hostname in DNS_TARGETS:
        if not can_resolve_hostname(hostname):
            incidents.append(
                Incident(
                    incident_type="dns_failure",
                    metric=f"dns:{hostname}",
                    observed_value=0,
                    threshold=1,
                    severity="warning"
                )
            )

    return incidents


def can_connect_to_target(host, port):
    """Return True if a TCP connection can be made to a target."""

    try:
        with socket.create_connection(
            (host, port),
            timeout=NETWORK_TIMEOUT
        ):
            return True

    except OSError:
        return False


def check_network_health():
    """Check whether configured TCP network targets are reachable."""

    incidents = []

    for host, port in NETWORK_TARGETS:
        if not can_connect_to_target(host, port):
            incidents.append(
                Incident(
                    incident_type="network_unreachable",
                    metric=f"network:{host}:{port}",
                    observed_value=0,
                    threshold=1,
                    severity="warning"
                )
            )

    return incidents


def check_log_health():
    """
    Check newly added log entries for configured error patterns.

    Log matches are grouped by log file so one monitoring cycle
    creates at most one incident per monitored log.
    """

    incidents = []
    matches = log_monitor.check_logs()
    matches_by_file = {}

    for match in matches:
        log_file = match["log_file"]
        matches_by_file.setdefault(log_file, []).append(match)

    for log_file, log_matches in matches_by_file.items():
        incidents.append(
            Incident(
                incident_type="log_error",
                metric=f"log:{log_file}",
                observed_value=len(log_matches),
                threshold=1,
                severity="warning"
            )
        )

    return incidents


def check_system_health(metrics):
    """Check collected metrics and other monitored conditions."""

    incidents = []

    if metrics["cpu_percent"] >= CPU_THRESHOLD:
        incidents.append(
            Incident(
                incident_type="high_cpu",
                metric="cpu_percent",
                observed_value=metrics["cpu_percent"],
                threshold=CPU_THRESHOLD,
                severity="warning"
            )
        )

    if metrics["memory_percent"] >= MEMORY_THRESHOLD:
        incidents.append(
            Incident(
                incident_type="high_memory",
                metric="memory_percent",
                observed_value=metrics["memory_percent"],
                threshold=MEMORY_THRESHOLD,
                severity="warning"
            )
        )

    if metrics["disk_percent"] >= DISK_THRESHOLD:
        incidents.append(
            Incident(
                incident_type="high_disk_usage",
                metric="disk_percent",
                observed_value=metrics["disk_percent"],
                threshold=DISK_THRESHOLD,
                severity="warning"
            )
        )

    incidents.extend(check_process_health())
    incidents.extend(check_dns_health())
    incidents.extend(check_network_health())
    incidents.extend(check_log_health())

    return incidents
