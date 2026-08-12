from services.email_notifier import send_email


def main():
    print("Sending OpsWatch test email...")

    result = send_email(
        subject="[OpsWatch] Test Email",
        body=(
            "This is a test notification from OpsWatch.\n\n"
            "If you received this message, the email "
            "notification system is working correctly."
        )
    )

    print("\nResult:")
    print(f"Attempted: {result['attempted']}")
    print(f"Success: {result['success']}")
    print(f"Details: {result['details']}")


if __name__ == "__main__":
    main()