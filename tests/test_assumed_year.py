import csv
from datetime import datetime
from unittest.mock import patch

import pytest

from logsentry.main import main


class FixedDatetime(datetime):
    """Keep the parser's assumed year independent of the test date."""

    @classmethod
    def now(cls, tz=None):
        return cls(2024, 7, 20, tzinfo=tz)


@pytest.fixture
def fixed_year(monkeypatch):
    monkeypatch.setattr("logsentry.parser.datetime", FixedDatetime)
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    monkeypatch.setattr("sys.stderr.isatty", lambda: False)


@pytest.mark.parametrize(
    "options",
    [
        ["--no-vt"],
        ["--no-vt", "--local-first"],
        [],
        ["--local-first"],
    ],
)
def test_assumed_year_warning_once_preserves_context_and_csv(
    tmp_path, monkeypatch, capsys, fixed_year, options,
):
    """Warn once in every display mode without changing parsed results."""
    log_file = tmp_path / "auth.log"
    output_file = tmp_path / "results.csv"
    log_file.write_text(
        "Jul 20 08:00:00 srv sshd[1]: "
        "Failed password for root from 10.0.0.1 port 45001 ssh2\n"
        "Jul 20 08:00:01 srv sshd[2]: "
        "Failed password for root from 10.0.0.1 port 45002 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv",
        [
            "logsentry",
            "-l", str(log_file),
            "-t", "1",
            "-o", str(output_file),
            *options,
        ],
    )

    with patch("logsentry.main.check_ip_virustotal") as query:
        main()

    query.assert_not_called()
    captured = capsys.readouterr()
    assert captured.err.count(
        "[WARN] Syslog timestamps lack a year; assumed 2024."
    ) == 1
    assert "Year rollover is not inferred." in captured.err
    assert "Syslog timestamps lack a year" not in captured.out
    assert "\x1b" not in captured.err

    with output_file.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        rows = list(reader)
        assert reader.fieldnames == [
            "ip",
            "malicious_engines",
            "total_attempts",
            "users",
            "first_seen",
            "last_seen",
            "window_start",
            "window_end",
            "window_attempts",
            "window_users",
        ]

    assert len(rows) == 1
    assert rows[0]["ip"] == "10.0.0.1"
    assert rows[0]["malicious_engines"] == "N/A"
    assert rows[0]["total_attempts"] == "2"
    assert rows[0]["first_seen"] == "2024-07-20T08:00:00"
    assert rows[0]["last_seen"] == "2024-07-20T08:00:01"


def test_assumed_year_warning_without_selected_ips(
    tmp_path, monkeypatch, capsys, fixed_year,
):
    """Report the assumption even when no IP reaches the threshold."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Jul 20 08:00:00 srv sshd[1]: "
        "Failed password for root from 10.0.0.1 port 45001 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", str(log_file), "-t", "5", "--no-vt"],
    )

    main()

    captured = capsys.readouterr()
    assert "[SCAN] Found 0 unique IPs." in captured.out
    assert captured.err.count(
        "[WARN] Syslog timestamps lack a year; assumed 2024."
    ) == 1


@pytest.mark.parametrize(
    "line",
    [
        (
            "2024-07-20T08:00:00 srv sshd[1]: "
            "Failed password for root from 10.0.0.1 port 45001 ssh2\n"
        ),
        (
            "srv sshd[1]: Failed password for root "
            "from 10.0.0.1 port 45001 ssh2\n"
        ),
        (
            "Feb 30 08:00:00 srv sshd[1]: "
            "Failed password for root from 10.0.0.1 port 45001 ssh2\n"
        ),
        (
            "Jul 20 08:00:00 srv sshd[1]: "
            "Accepted publickey for root from 10.0.0.1 port 45001 ssh2\n"
        ),
        "Jul 20 08:00:00 srv systemd[1]: Started example service.\n",
        "",
    ],
    ids=["iso", "undated", "invalid-date", "accepted", "unrelated", "empty"],
)
def test_no_assumed_year_warning_without_valid_syslog_failures(
    tmp_path, monkeypatch, capsys, fixed_year, line,
):
    """Do not warn about assumptions absent from failed-event analysis."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(line, encoding="utf-8")
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", str(log_file), "-t", "1", "--no-vt"],
    )

    main()

    captured = capsys.readouterr()
    assert "Syslog timestamps lack a year" not in captured.err
    assert "Year rollover is not inferred." not in captured.err