import os

from config import (
    LOG_FILES,
    LOG_ERROR_PATTERNS
)

from data.database import (
    initialize_database,
    get_log_position,
    set_log_position
)


class LogMonitor:
    def __init__(self):
        """
        Create a log monitor and restore saved file positions.

        Database initialization is safe to call more than once and
        keeps this class usable both from OpsWatch and standalone tests.
        """

        initialize_database()

        self.file_positions = {}

        for log_file in LOG_FILES:
            self.file_positions[log_file] = (
                get_log_position(log_file)
            )

    def read_new_lines(self, log_file):
        """
        Read only lines that were added since the previous check.

        The last-read position is stored in SQLite so it survives
        OpsWatch restarts.
        """

        if not os.path.exists(log_file):
            return []

        current_size = os.path.getsize(log_file)

        last_position = self.file_positions.get(
            log_file
        )

        # If this log has never been monitored before, begin at
        # the current end of the file. Existing historical entries
        # are treated as baseline rather than new incidents.
        if last_position is None:
            self.file_positions[log_file] = current_size

            set_log_position(
                log_file,
                current_size
            )

            return []

        # If the file became smaller, it was probably cleared
        # or rotated. Begin reading the new contents from byte 0.
        if current_size < last_position:
            last_position = 0

        with open(
            log_file,
            "r",
            encoding="utf-8",
            errors="replace"
        ) as file:

            file.seek(last_position)

            new_lines = file.readlines()

            new_position = file.tell()

        self.file_positions[log_file] = (
            new_position
        )

        set_log_position(
            log_file,
            new_position
        )

        return new_lines

    def find_errors(self, log_file):
        """
        Search newly added log lines for configured error patterns.
        """

        matches = []

        new_lines = self.read_new_lines(
            log_file
        )

        for line in new_lines:
            clean_line = line.strip()

            for pattern in LOG_ERROR_PATTERNS:

                if pattern.lower() in clean_line.lower():

                    matches.append(
                        {
                            "log_file": log_file,
                            "pattern": pattern,
                            "message": clean_line
                        }
                    )

                    # One line only needs to match once,
                    # even if it contains multiple patterns.
                    break

        return matches

    def check_logs(self):
        """
        Check all configured log files for newly added error entries.
        """

        matches = []

        for log_file in LOG_FILES:
            matches.extend(
                self.find_errors(log_file)
            )

        return matches
