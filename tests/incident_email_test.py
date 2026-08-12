from core.incident import Incident
from services.email_notifier import send_incident_notification


def main():
    incident = Incident(
        incident_type="process_missing",
        metric="process:demo_service.py",
        observed_value=0,
        threshold=1,
        severity="warning"
    )

    print("Sending OpsWatch incident test email...")

    result = send_incident_notification(
        "opened",
        incident
    )

    print("\nResult:")
    print(f"Attempted: {result['attempted']}")
    print(f"Success: {result['success']}")
    print(f"Details: {result['details']}")


if __name__ == "__main__":
    main()