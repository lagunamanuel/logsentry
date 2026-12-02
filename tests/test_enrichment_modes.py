import csv
from unittest.mock import call, patch

import pytest

from logsentry.main import main


@pytest.fixture
def scan_files(tmp_path, monkeypatch):
    """Prepare a real log and CSV destination without external requests."""
    log_file = tmp_path / "auth.log"
    output_file = tmp_path / "results.csv"
    log_file.write_text(
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed password for root from 8.8.8.8 port 45001 ssh2\n"
        "2026-07-20T08:00:01 srv sshd[2]: "
        "Failed password for admin from 1.1.1.1 port 45002 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    return log_file, output_file


def _argv(log_file, output_file, *options):
    return [
        "logsentry",
        "-l", str(log_file),
        "-t", "1",
        "-o", str(output_file),
        *options,
    ]


def _csv_results(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return [
            (row["ip"], row["malicious_engines"])
            for row in csv.DictReader(stream)
        ]


@pytest.mark.parametrize("configured_key", [False, True])
@pytest.mark.parametrize("options", [[], ["--local-first"]])
def test_local_default_never_enables_vt_from_environment(
    scan_files, monkeypatch, capsys, configured_key, options,
):
    """Keep local analysis independent of credentials and display modifiers."""
    log_file, output_file = scan_files
    monkeypatch.delenv("VT_API_KEY", raising=False)
    if configured_key:
        monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv", _argv(log_file, output_file, *options),
    )

    with (
        patch("logsentry.main.check_ip_virustotal") as query,
        patch("logsentry.main.time.sleep") as sleep,
    ):
        main()

    query.assert_not_called()
    sleep.assert_not_called()
    assert _csv_results(output_file) == [
        ("8.8.8.8", "N/A"),
        ("1.1.1.1", "N/A"),
    ]
    output = capsys.readouterr().out
    assert "VirusTotal  Disabled (local analysis)" in output
    assert "[VT] VIRUSTOTAL LOOKUPS" not in output
    assert "| VirusTotal" not in output


@pytest.mark.parametrize(
    "option, expected_delays",
    [("--vt", 15), ("--vt-premium", 0)],
)
def test_explicit_vt_modes_preserve_queries_and_select_delays(
    scan_files, monkeypatch, capsys, option, expected_delays,
):
    """Query explicitly and let premium affect waits, not exported results."""
    log_file, output_file = scan_files
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv", _argv(log_file, output_file, option),
    )
    response = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 1},
            },
        },
    }

    with (
        patch(
            "logsentry.main.check_ip_virustotal",
            return_value=response,
        ) as query,
        patch("logsentry.main.time.sleep") as sleep,
    ):
        main()

    assert query.call_args_list == [
        call("8.8.8.8", quiet=True),
        call("1.1.1.1", quiet=True),
    ]
    assert sleep.call_args_list == [call(1)] * expected_delays
    assert _csv_results(output_file) == [
        ("8.8.8.8", "1"),
        ("1.1.1.1", "1"),
    ]
    assert "1 engine flagged" in capsys.readouterr().out


@pytest.mark.parametrize("option", ["--vt", "--vt-premium"])
def test_explicit_vt_requires_credentials(
    scan_files, monkeypatch, capsys, option,
):
    """Fail clearly rather than silently ignoring requested enrichment."""
    log_file, output_file = scan_files
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr(
        "sys.argv", _argv(log_file, output_file, option),
    )

    with patch("logsentry.main.analyze_log") as analyze:
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 2
    analyze.assert_not_called()
    assert not output_file.exists()
    assert "[ERROR] VT_API_KEY" in capsys.readouterr().err


def test_vt_modes_are_mutually_exclusive(
    scan_files, monkeypatch, capsys,
):
    """Reject contradictory lookup modes before analyzing input."""
    log_file, output_file = scan_files
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv",
        _argv(log_file, output_file, "--vt", "--vt-premium"),
    )

    with patch("logsentry.main.analyze_log") as analyze:
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 2
    analyze.assert_not_called()
    assert "not allowed with argument" in capsys.readouterr().err


@pytest.mark.parametrize("option", ["--no-vt", "--premium"])
def test_removed_enrichment_options_are_rejected(
    scan_files, monkeypatch, capsys, option,
):
    """Do not retain obsolete flags with ambiguous behavior."""
    log_file, output_file = scan_files
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr(
        "sys.argv", _argv(log_file, output_file, option),
    )

    with patch("logsentry.main.analyze_log") as analyze:
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 2
    analyze.assert_not_called()
    assert f"unrecognized arguments: {option}" in capsys.readouterr().err


def test_help_documents_opt_in_enrichment(monkeypatch, capsys):
    """Advertise the new modes without obsolete options."""
    monkeypatch.setattr("sys.argv", ["logsentry", "--help"])
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "--vt" in output
    assert "--vt-premium" in output
    assert "--local-first" in output
    assert "--no-vt" not in output
    assert "--premium" not in output