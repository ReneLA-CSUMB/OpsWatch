import os

import services.log_monitor as log_monitor_module


def install_fake_position_store(
    monkeypatch,
    initial=None
):
    """
    Replace SQLite-backed log-position functions with an in-memory store.
    """

    positions = dict(
        initial or {}
    )

    monkeypatch.setattr(
        log_monitor_module,
        "initialize_database",
        lambda: None
    )

    monkeypatch.setattr(
        log_monitor_module,
        "get_log_position",
        lambda log_file: positions.get(
            log_file
        )
    )

    def fake_set_log_position(
        log_file,
        position
    ):
        positions[log_file] = position

    monkeypatch.setattr(
        log_monitor_module,
        "set_log_position",
        fake_set_log_position
    )

    return positions


def test_init_restores_saved_positions(
    monkeypatch
):
    monkeypatch.setattr(
        log_monitor_module,
        "LOG_FILES",
        [
            "first.log",
            "second.log"
        ]
    )

    positions = install_fake_position_store(
        monkeypatch,
        {
            "first.log": 10,
            "second.log": 25
        }
    )

    monitor = (
        log_monitor_module.LogMonitor()
    )

    assert monitor.file_positions == {
        "first.log": 10,
        "second.log": 25
    }

    assert positions == {
        "first.log": 10,
        "second.log": 25
    }


def test_missing_log_file_returns_empty(
    tmp_path,
    monkeypatch
):
    missing_file = (
        tmp_path / "missing.log"
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_FILES",
        []
    )

    install_fake_position_store(
        monkeypatch
    )

    monitor = (
        log_monitor_module.LogMonitor()
    )

    assert (
        monitor.read_new_lines(
            str(missing_file)
        )
        == []
    )


def test_first_read_baselines_existing_file(
    tmp_path,
    monkeypatch
):
    log_file = (
        tmp_path / "baseline.log"
    )

    log_file.write_text(
        "ERROR historical failure\n"
        "normal historical line\n",
        encoding="utf-8"
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_FILES",
        []
    )

    positions = install_fake_position_store(
        monkeypatch
    )

    monitor = (
        log_monitor_module.LogMonitor()
    )

    result = monitor.read_new_lines(
        str(log_file)
    )

    expected_position = os.path.getsize(
        log_file
    )

    assert result == []
    assert (
        monitor.file_positions[
            str(log_file)
        ]
        == expected_position
    )
    assert (
        positions[str(log_file)]
        == expected_position
    )


def test_read_new_lines_only_returns_appended_content(
    tmp_path,
    monkeypatch
):
    log_file = (
        tmp_path / "append.log"
    )

    log_file.write_text(
        "historical line\n",
        encoding="utf-8"
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_FILES",
        []
    )

    positions = install_fake_position_store(
        monkeypatch
    )

    monitor = (
        log_monitor_module.LogMonitor()
    )

    # First read establishes the baseline.
    assert (
        monitor.read_new_lines(
            str(log_file)
        )
        == []
    )

    with log_file.open(
        "a",
        encoding="utf-8"
    ) as file:
        file.write(
            "new line one\n"
            "new line two\n"
        )

    new_lines = monitor.read_new_lines(
        str(log_file)
    )

    assert new_lines == [
        "new line one\n",
        "new line two\n"
    ]

    expected_position = os.path.getsize(
        log_file
    )

    assert (
        monitor.file_positions[
            str(log_file)
        ]
        == expected_position
    )
    assert (
        positions[str(log_file)]
        == expected_position
    )


def test_saved_position_survives_new_monitor_instance(
    tmp_path,
    monkeypatch
):
    log_file = (
        tmp_path / "persistent.log"
    )

    log_file.write_text(
        "existing line\n",
        encoding="utf-8"
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_FILES",
        [
            str(log_file)
        ]
    )

    positions = install_fake_position_store(
        monkeypatch
    )

    first_monitor = (
        log_monitor_module.LogMonitor()
    )

    # Establish and save the initial EOF position.
    assert (
        first_monitor.read_new_lines(
            str(log_file)
        )
        == []
    )

    with log_file.open(
        "a",
        encoding="utf-8"
    ) as file:
        file.write(
            "line after restart\n"
        )

    second_monitor = (
        log_monitor_module.LogMonitor()
    )

    assert (
        second_monitor.read_new_lines(
            str(log_file)
        )
        == [
            "line after restart\n"
        ]
    )


def test_truncated_file_restarts_from_beginning(
    tmp_path,
    monkeypatch
):
    log_file = (
        tmp_path / "rotated.log"
    )

    original_text = (
        "historical line one\n"
        "historical line two\n"
        "historical line three\n"
    )

    log_file.write_text(
        original_text,
        encoding="utf-8"
    )

    old_position = os.path.getsize(
        log_file
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_FILES",
        []
    )

    positions = install_fake_position_store(
        monkeypatch,
        {
            str(log_file):
                old_position
        }
    )

    monitor = (
        log_monitor_module.LogMonitor()
    )

    monitor.file_positions[
        str(log_file)
    ] = old_position

    # Simulate clearing or rotating the file.
    log_file.write_text(
        "ERROR new failure\n",
        encoding="utf-8"
    )

    new_lines = monitor.read_new_lines(
        str(log_file)
    )

    assert new_lines == [
        "ERROR new failure\n"
    ]

    new_position = os.path.getsize(
        log_file
    )

    assert (
        positions[str(log_file)]
        == new_position
    )


def test_find_errors_is_case_insensitive(
    tmp_path,
    monkeypatch
):
    log_file = (
        tmp_path / "errors.log"
    )

    log_file.write_text(
        "",
        encoding="utf-8"
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_FILES",
        []
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_ERROR_PATTERNS",
        [
            "ERROR",
            "CRITICAL"
        ]
    )

    install_fake_position_store(
        monkeypatch
    )

    monitor = (
        log_monitor_module.LogMonitor()
    )

    # Establish baseline at empty EOF.
    monitor.read_new_lines(
        str(log_file)
    )

    with log_file.open(
        "a",
        encoding="utf-8"
    ) as file:
        file.write(
            "error lower case failure\n"
            "CrItIcAl mixed case failure\n"
            "ordinary information\n"
        )

    matches = monitor.find_errors(
        str(log_file)
    )

    assert len(matches) == 2

    assert matches[0] == {
        "log_file": str(log_file),
        "pattern": "ERROR",
        "message":
            "error lower case failure"
    }

    assert matches[1] == {
        "log_file": str(log_file),
        "pattern": "CRITICAL",
        "message":
            "CrItIcAl mixed case failure"
    }


def test_one_line_matches_only_once(
    tmp_path,
    monkeypatch
):
    log_file = (
        tmp_path / "multiple_patterns.log"
    )

    log_file.write_text(
        "",
        encoding="utf-8"
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_FILES",
        []
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_ERROR_PATTERNS",
        [
            "ERROR",
            "CRITICAL"
        ]
    )

    install_fake_position_store(
        monkeypatch
    )

    monitor = (
        log_monitor_module.LogMonitor()
    )

    monitor.read_new_lines(
        str(log_file)
    )

    with log_file.open(
        "a",
        encoding="utf-8"
    ) as file:
        file.write(
            "ERROR and CRITICAL on one line\n"
        )

    matches = monitor.find_errors(
        str(log_file)
    )

    assert len(matches) == 1
    assert (
        matches[0]["pattern"]
        == "ERROR"
    )


def test_find_errors_ignores_nonmatching_lines(
    tmp_path,
    monkeypatch
):
    log_file = (
        tmp_path / "clean.log"
    )

    log_file.write_text(
        "",
        encoding="utf-8"
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_FILES",
        []
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_ERROR_PATTERNS",
        [
            "ERROR",
            "CRITICAL",
            "Exception"
        ]
    )

    install_fake_position_store(
        monkeypatch
    )

    monitor = (
        log_monitor_module.LogMonitor()
    )

    monitor.read_new_lines(
        str(log_file)
    )

    with log_file.open(
        "a",
        encoding="utf-8"
    ) as file:
        file.write(
            "INFO application started\n"
            "DEBUG health check passed\n"
        )

    assert (
        monitor.find_errors(
            str(log_file)
        )
        == []
    )


def test_check_logs_aggregates_all_configured_files(
    tmp_path,
    monkeypatch
):
    first_file = (
        tmp_path / "first.log"
    )

    second_file = (
        tmp_path / "second.log"
    )

    first_file.write_text(
        "",
        encoding="utf-8"
    )

    second_file.write_text(
        "",
        encoding="utf-8"
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_FILES",
        [
            str(first_file),
            str(second_file)
        ]
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_ERROR_PATTERNS",
        [
            "ERROR"
        ]
    )

    install_fake_position_store(
        monkeypatch
    )

    monitor = (
        log_monitor_module.LogMonitor()
    )

    # Baseline both files.
    assert monitor.check_logs() == []

    with first_file.open(
        "a",
        encoding="utf-8"
    ) as file:
        file.write(
            "ERROR first file failure\n"
        )

    with second_file.open(
        "a",
        encoding="utf-8"
    ) as file:
        file.write(
            "ERROR second file failure\n"
        )

    matches = monitor.check_logs()

    assert len(matches) == 2

    matched_files = {
        match["log_file"]
        for match in matches
    }

    assert matched_files == {
        str(first_file),
        str(second_file)
    }


def test_second_check_does_not_repeat_old_errors(
    tmp_path,
    monkeypatch
):
    log_file = (
        tmp_path / "dedup.log"
    )

    log_file.write_text(
        "",
        encoding="utf-8"
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_FILES",
        [
            str(log_file)
        ]
    )

    monkeypatch.setattr(
        log_monitor_module,
        "LOG_ERROR_PATTERNS",
        [
            "ERROR"
        ]
    )

    install_fake_position_store(
        monkeypatch
    )

    monitor = (
        log_monitor_module.LogMonitor()
    )

    # Establish baseline.
    assert monitor.check_logs() == []

    with log_file.open(
        "a",
        encoding="utf-8"
    ) as file:
        file.write(
            "ERROR one-time failure\n"
        )

    first_matches = monitor.check_logs()
    second_matches = monitor.check_logs()

    assert len(first_matches) == 1
    assert second_matches == []
