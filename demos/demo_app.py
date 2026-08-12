import logging
import time


LOG_FILE = "demo_app.log"


def setup_logger():
    logger = logging.getLogger("DemoApp")
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        file_handler = logging.FileHandler(
            LOG_FILE
        )

        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s"
        )

        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def main():
    logger = setup_logger()

    print("OpsWatch demo app started.")
    print("Commands:")
    print("  i = write INFO entry")
    print("  e = write ERROR entry")
    print("  c = write CRITICAL entry")
    print("  q = quit")

    logger.info("Demo application started")

    while True:
        command = input("> ").strip().lower()

        if command == "i":
            logger.info(
                "Demo application is operating normally"
            )

            print("INFO entry written.")

        elif command == "e":
            logger.error(
                "Database connection failed"
            )

            print("ERROR entry written.")

        elif command == "c":
            logger.critical(
                "Application encountered a critical failure"
            )

            print("CRITICAL entry written.")

        elif command == "q":
            logger.info("Demo application stopped")

            print("Demo app stopped.")
            break

        else:
            print(
                "Unknown command. "
                "Use i, e, c, or q."
            )


if __name__ == "__main__":
    main()