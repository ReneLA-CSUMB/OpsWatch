from dataclasses import dataclass, field
from datetime import datetime
import socket
import uuid


@dataclass
class Incident:
    incident_type: str
    metric: str
    observed_value: float
    threshold: float
    severity: str

    hostname: str = field(default_factory=socket.gethostname)
    status: str = "open"

    timestamp: datetime = field(default_factory=datetime.now)
    last_updated: datetime = field(default_factory=datetime.now)
    resolved_at: datetime | None = None

    occurrence_count: int = 1

    incident_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    def update(self, observed_value):
        """Update an existing incident with a new reading."""

        self.observed_value = observed_value
        self.last_updated = datetime.now()
        self.occurrence_count += 1

    def resolve(self):
        """Mark an incident as resolved."""

        self.status = "resolved"
        self.resolved_at = datetime.now()
        self.last_updated = self.resolved_at

    def to_dict(self):
        """Convert the incident into a dictionary."""

        return {
            "incident_id": self.incident_id,
            "hostname": self.hostname,
            "incident_type": self.incident_type,
            "metric": self.metric,
            "observed_value": self.observed_value,
            "threshold": self.threshold,
            "severity": self.severity,
            "status": self.status,
            "timestamp": self.timestamp.isoformat(),
            "last_updated": self.last_updated.isoformat(),
            "resolved_at": (
                self.resolved_at.isoformat()
                if self.resolved_at
                else None
            ),
            "occurrence_count": self.occurrence_count
        }