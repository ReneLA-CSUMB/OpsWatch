import os


def _get_env_bool(name, default):
    """Return a boolean environment setting with a safe default."""

    value = os.getenv(name)

    if value is None:
        return default

    return value.strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _get_env_int(name, default):
    """Return an integer environment setting with a safe default."""

    value = os.getenv(name)

    if value is None:
        return default

    try:
        return int(value)

    except ValueError as error:
        raise ValueError(
            f"{name} must be an integer."
        ) from error


def _get_env_list(name, default=None):
    """Return a comma-separated environment setting as a list."""

    value = os.getenv(name)

    if value is None:
        return list(default or [])

    return [
        item.strip()
        for item in value.split(",")
        if item.strip()
    ]


# -----------------------------------------------------------------------------
# System monitoring
# -----------------------------------------------------------------------------

CPU_THRESHOLD = _get_env_int(
    "OPSWATCH_CPU_THRESHOLD",
    80,
)

MEMORY_THRESHOLD = _get_env_int(
    "OPSWATCH_MEMORY_THRESHOLD",
    99,
)

DISK_THRESHOLD = _get_env_int(
    "OPSWATCH_DISK_THRESHOLD",
    85,
)

CHECK_INTERVAL = _get_env_int(
    "OPSWATCH_CHECK_INTERVAL",
    10,
)


# Processes or scripts OpsWatch should verify are running.
MONITORED_PROCESSES = _get_env_list(
    "OPSWATCH_MONITORED_PROCESSES",
    [
        "demo_service.py",
    ],
)


# DNS targets OpsWatch should verify can be resolved.
DNS_TARGETS = _get_env_list(
    "OPSWATCH_DNS_TARGETS",
    [
        "example.com",
    ],
)


# TCP network targets.
#
# Keep these explicitly configured in code because each target contains both
# a hostname/IP and a port number.
NETWORK_TARGETS = [
    ("1.1.1.1", 443),
]

NETWORK_TIMEOUT = _get_env_int(
    "OPSWATCH_NETWORK_TIMEOUT",
    3,
)


# -----------------------------------------------------------------------------
# Log monitoring
# -----------------------------------------------------------------------------

LOG_FILES = _get_env_list(
    "OPSWATCH_LOG_FILES",
    [
        "demo_app.log",
    ],
)

LOG_ERROR_PATTERNS = [
    "ERROR",
    "CRITICAL",
    "FATAL",
    "Exception",
    "Traceback",
]


# -----------------------------------------------------------------------------
# Automatic remediation
# -----------------------------------------------------------------------------

AUTO_REMEDIATION_ENABLED = _get_env_bool(
    "OPSWATCH_AUTO_REMEDIATION_ENABLED",
    True,
)

REMEDIATION_RETRY_ENABLED = _get_env_bool(
    "OPSWATCH_REMEDIATION_RETRY_ENABLED",
    True,
)

REMEDIATION_RETRY_INTERVAL = _get_env_int(
    "OPSWATCH_REMEDIATION_RETRY_INTERVAL",
    30,
)

REMEDIATION_MAX_ATTEMPTS = _get_env_int(
    "OPSWATCH_REMEDIATION_MAX_ATTEMPTS",
    3,
)


# Approved remediation actions.
#
# Only explicitly listed metrics may be remediated automatically.
# Commands are configuration-owned and are never built from incident input.
REMEDIATION_ACTIONS = {
    "process:demo_service.py": {
        "enabled": True,
        "command": [
            "python",
            "demos/demo_service.py",
        ],
    },
}


# -----------------------------------------------------------------------------
# Email notifications
# -----------------------------------------------------------------------------

EMAIL_NOTIFICATIONS_ENABLED = _get_env_bool(
    "OPSWATCH_EMAIL_NOTIFICATIONS_ENABLED",
    True,
)

EMAIL_SMTP_HOST = os.getenv(
    "OPSWATCH_EMAIL_SMTP_HOST",
    "smtp.gmail.com",
)

EMAIL_SMTP_PORT = _get_env_int(
    "OPSWATCH_EMAIL_SMTP_PORT",
    587,
)

# Sender/recipient addresses are environment-configured so a public repository
# does not contain account-specific addresses.
EMAIL_SENDER = os.getenv(
    "OPSWATCH_EMAIL_SENDER",
    "",
)

EMAIL_RECIPIENTS = _get_env_list(
    "OPSWATCH_EMAIL_RECIPIENTS",
)


EMAIL_NOTIFY_ON_OPEN = _get_env_bool(
    "OPSWATCH_EMAIL_NOTIFY_ON_OPEN",
    True,
)

EMAIL_NOTIFY_ON_RESOLVED = _get_env_bool(
    "OPSWATCH_EMAIL_NOTIFY_ON_RESOLVED",
    True,
)

EMAIL_NOTIFY_ON_REMEDIATION_SUCCESS = _get_env_bool(
    "OPSWATCH_EMAIL_NOTIFY_ON_REMEDIATION_SUCCESS",
    True,
)

EMAIL_NOTIFY_ON_REMEDIATION_FAILURE = _get_env_bool(
    "OPSWATCH_EMAIL_NOTIFY_ON_REMEDIATION_FAILURE",
    True,
)


# The Gmail App Password is intentionally not stored here.
# services/email_notifier.py reads it from:
# OPSWATCH_EMAIL_PASSWORD


# -----------------------------------------------------------------------------
# Claude incident analysis
# -----------------------------------------------------------------------------

CLAUDE_ANALYSIS_ENABLED = _get_env_bool(
    "OPSWATCH_CLAUDE_ANALYSIS_ENABLED",
    True,
)

CLAUDE_MODEL = os.getenv(
    "OPSWATCH_CLAUDE_MODEL",
    "claude-sonnet-5",
)

CLAUDE_MAX_TOKENS = _get_env_int(
    "OPSWATCH_CLAUDE_MAX_TOKENS",
    4500,
)

CLAUDE_TIMEOUT_SECONDS = _get_env_int(
    "OPSWATCH_CLAUDE_TIMEOUT_SECONDS",
    45,
)


# The Anthropic API key is intentionally not stored here.
# services/incident_analyzer.py reads it from:
# ANTHROPIC_API_KEY
