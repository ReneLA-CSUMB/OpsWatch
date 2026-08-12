class IncidentManager:
    def __init__(self, existing_incidents=None):
        self.active_incidents = {}

        if existing_incidents:
            for incident in existing_incidents:
                key = self._get_incident_key(incident)

                self.active_incidents[key] = incident

    @staticmethod
    def _get_incident_key(incident):
        """
        Create a unique key for an incident condition.

        The metric is included so multiple incidents of the
        same type can exist on the same host.
        """

        return (
            incident.hostname,
            incident.incident_type,
            incident.metric
        )

    def process_incidents(self, detected_incidents):
        """
        Process incidents detected during the current monitoring cycle.

        Returns three lists:
        - opened: newly created incidents
        - active: incidents that were already open
        - resolved: incidents whose condition returned to normal
        """

        opened = []
        active = []
        resolved = []

        detected_keys = set()

        # Process conditions that are currently abnormal
        for detected_incident in detected_incidents:

            key = self._get_incident_key(
                detected_incident
            )

            detected_keys.add(key)

            # Incident already exists
            if key in self.active_incidents:
                existing_incident = (
                    self.active_incidents[key]
                )

                existing_incident.update(
                    detected_incident.observed_value
                )

                active.append(existing_incident)

            # This is a new incident
            else:
                self.active_incidents[key] = (
                    detected_incident
                )

                opened.append(detected_incident)

        # Look for previously active incidents
        # that are no longer being detected
        for key, incident in list(
            self.active_incidents.items()
        ):

            if key not in detected_keys:
                incident.resolve()

                resolved.append(incident)

                del self.active_incidents[key]

        return {
            "opened": opened,
            "active": active,
            "resolved": resolved
        }