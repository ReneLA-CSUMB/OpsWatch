from services.log_monitor import LogMonitor


def main():
    monitor = LogMonitor()

    print("Checking logs...")

    matches = monitor.check_logs()

    if not matches:
        print("No new errors found.")

    for match in matches:
        print(
            f"Log: {match['log_file']} | "
            f"Pattern: {match['pattern']} | "
            f"Message: {match['message']}"
        )

    input("\nAdd more log entries, then press Enter...")

    print("\nChecking logs again...")

    matches = monitor.check_logs()

    if not matches:
        print("No new errors found.")

    for match in matches:
        print(
            f"Log: {match['log_file']} | "
            f"Pattern: {match['pattern']} | "
            f"Message: {match['message']}"
        )


if __name__ == "__main__":
    main()