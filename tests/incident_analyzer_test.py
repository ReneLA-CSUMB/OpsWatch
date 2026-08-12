from pprint import pprint

from data.database import (
    get_recent_incidents
)

from services.incident_analyzer import (
    analyze_incident
)


def main():
    incidents = get_recent_incidents(
        limit=1
    )

    if not incidents:
        print(
            "No incidents are available to analyze."
        )

        return

    incident_id = (
        "2b3db0fd-c874-45cd-b9c5-ce68fd035479"
    )

    print(
        "Analyzing incident:"
    )

    print(
        incident_id
    )

    result = analyze_incident(
        incident_id
    )

    print(
        "\nResult:\n"
    )

    pprint(
        result,
        sort_dicts=False
    )


if __name__ == "__main__":
    main()