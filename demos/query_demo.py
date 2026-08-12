from data.database import (
    initialize_database,
    get_all_incidents,
    get_open_incidents,
    get_resolved_incidents,
    get_recent_incidents,
    get_incident_with_events
)


def print_incident(incident):
    """Print a short summary of an incident."""

    print(
        f"{incident['incident_id']} | "
        f"{incident['hostname']} | "
        f"{incident['incident_type']} | "
        f"{incident['status']} | "
        f"occurrences={incident['occurrence_count']}"
    )


def main():
    initialize_database()

    print("\nALL INCIDENTS")
    print("-" * 60)

    incidents = get_all_incidents()

    for incident in incidents:
        print_incident(incident)

    print("\nOPEN INCIDENTS")
    print("-" * 60)

    open_incidents = get_open_incidents()

    for incident in open_incidents:
        print_incident(incident)

    print("\nRESOLVED INCIDENTS")
    print("-" * 60)

    resolved_incidents = get_resolved_incidents()

    for incident in resolved_incidents:
        print_incident(incident)

    print("\n5 MOST RECENT INCIDENTS")
    print("-" * 60)

    recent_incidents = get_recent_incidents(5)

    for incident in recent_incidents:
        print_incident(incident)

    # Show the full timeline for the newest incident.
    if incidents:
        incident_id = incidents[0]["incident_id"]

        full_incident = get_incident_with_events(
            incident_id
        )

        print("\nINCIDENT DETAILS")
        print("-" * 60)

        print(
            f"ID: {full_incident['incident_id']}"
        )
        print(
            f"Host: {full_incident['hostname']}"
        )
        print(
            f"Type: {full_incident['incident_type']}"
        )
        print(
            f"Status: {full_incident['status']}"
        )
        print(
            f"Occurrences: "
            f"{full_incident['occurrence_count']}"
        )

        print("\nEVENT TIMELINE")
        print("-" * 60)

        for event in full_incident["events"]:
            print(
                f"{event['timestamp']} | "
                f"{event['event_type']} | "
                f"value={event['observed_value']}"
            )


if __name__ == "__main__":
    main()