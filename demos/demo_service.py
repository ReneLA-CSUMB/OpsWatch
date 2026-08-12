import time


def main():
    print("OpsWatch demo service started.")
    print("Press Ctrl+C to stop.")

    try:
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\nDemo service stopped.")


if __name__ == "__main__":
    main()