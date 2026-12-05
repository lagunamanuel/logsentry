from unittest.mock import patch
from logsentry.parser import AnalysisDiagnostics, IPSummary
import pytest
import requests
from logsentry.main import evaluate_vt_data, main
from unittest.mock import Mock, patch
import csv

def _summary(ip):
    """A selected IP with minimal local context for CLI-only tests."""
    return IPSummary(
        ip=ip,
        total_attempts=1,
        users={"root": 1},
        first_seen=None,
        last_seen=None,
    )
def _csv_ip_results(path):
    """Read IP and VT results independently of additional context columns."""
    with path.open(encoding="utf-8", newline="") as file:
        return [
            (row["ip"], row["malicious_engines"])
            for row in csv.DictReader(file)
        ]
@pytest.mark.parametrize(
    "extra_args, threshold, window_seconds",
    [
        ([], 5, None),
        (["-t", "3", "--window", "60"], 3, 60),
        (["-t", "3", "-w", "60"], 3, 60),
    ],
)

def test_main_passes_detection_parameters(
        monkeypatch, capsys, extra_args, threshold, window_seconds,
):
    """Forward detection parameters without querying VT in local mode."""
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", "auth.log"] + extra_args,
    )

    with (
        patch(
            "logsentry.main.analyze_log",
            return_value=[_summary("1.2.3.4")],
        ) as extract,
        patch("logsentry.main.check_ip_virustotal") as check_vt,
    ):
        main()

    extract.assert_called_once_with(
        "auth.log",
        threshold,
        window_seconds=window_seconds,
        diagnostics=AnalysisDiagnostics(),
        ip_filter=None,
        evidence_limit=0,
    )
    check_vt.assert_not_called()
    captured = capsys.readouterr()
    assert "[IP] 1.2.3.4" in captured.out
    assert "VirusTotal  Disabled (local analysis)" in captured.out
    assert "[DONE] Elapsed time:" in captured.out
    assert "[FILE] CSV size:" not in captured.out


@pytest.mark.parametrize(
    "extra_args, expected_error",
    [
        (
                ["--window", "0"],
                "[ERROR] --window must be a positive number of seconds",
        ),
        (
                ["--window", "-1"],
                "[ERROR] --window must be a positive number of seconds",
        ),
        (
                ["--window", "abc"],
                "invalid int value: 'abc'",
        ),
        (
                ["--window", "1.5"],
                "invalid int value: '1.5'",
        ),
        (
                ["--window", "60", "--threshold", "0"],
                "[ERROR] --threshold must be positive",
        ),
        (
                ["--window", "60", "--threshold", "-1"],
                "[ERROR] --threshold must be positive",
        ),
        (
                ["-w", "0"],
                "[ERROR] --window must be a positive number of seconds",
        ),
    ],
)
def test_main_rejects_invalid_window_arguments(
        monkeypatch, capsys, extra_args, expected_error,
):
    """Reject invalid arguments before reading the log."""
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", "auth.log"] + extra_args,
    )

    with patch("logsentry.main.analyze_log") as extract:
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 2
    extract.assert_not_called()
    assert expected_error in capsys.readouterr().err


def test_main_reports_incompatible_timestamps(monkeypatch, capsys):
    """Report timezone ambiguity using the project's error-message style."""
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", "auth.log", "--window", "60"],
    )
    message = "Cannot mix timezone-aware and naive timestamps"

    with patch(
            "logsentry.main.analyze_log",
            side_effect=ValueError(message),
    ):
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 2
    assert f"[ERROR] {message}" in capsys.readouterr().err


@pytest.mark.parametrize(
    "extra_args, expected_ips",
    [
        ([], ["1.2.3.4", "5.6.7.8"]),
        (["--window", "60"], ["1.2.3.4"]),
        (["-w", "60"], ["1.2.3.4"]),
    ],
)
def test_main_local_scan_and_csv(
        tmp_path, monkeypatch, capsys, extra_args, expected_ips,
):
    """Check real parsing and CSV export with and without a window."""
    log_file = tmp_path / "auth.log"
    output_file = tmp_path / "results.csv"
    log_file.write_text(
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2\n"
        "2026-07-20T08:00:00 srv sshd[2]: "
        "Failed password for root from 5.6.7.8 port 22 ssh2\n"
        "2026-07-20T08:00:30 srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2\n"
        "2026-07-20T08:02:00 srv sshd[2]: "
        "Failed password for root from 5.6.7.8 port 22 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr(
        "sys.argv",
        [
            "logsentry",
            "-l", str(log_file),
            "-t", "2",
            "-o", str(output_file),
        ] + extra_args,
    )

    with (
        patch("logsentry.main.check_ip_virustotal") as check_vt,
        patch(
            "logsentry.main.time.monotonic",
            side_effect=[100.0, 3761.0],
        ),
    ):
        main()

    check_vt.assert_not_called()
    assert _csv_ip_results(output_file) == [
        (ip, "N/A") for ip in expected_ips
    ]
    captured = capsys.readouterr()
    output = captured.out

    assert "[SCAN] ANALYSIS" in output
    assert "[RESULTS] DETECTED IPs" in output
    assert "[SUMMARY] EXECUTION" in output

    assert (
            output.index("[SCAN] ANALYSIS")
            < output.index("[RESULTS] DETECTED IPs")
            < output.index("[SUMMARY] EXECUTION")
    )

    for ip in expected_ips:
        assert output.count(f"[IP] {ip}") == 1

    assert "Global attempts" in output
    assert ("Window attempts" in output) == bool(extra_args)
    assert "Skipping VirusTotal" not in output
    assert f"[SCAN] Found {len(expected_ips)} unique IPs." in captured.out
    assert "[FILE] Results exported to " in captured.out
    assert "[DONE] Elapsed time: 1:01:01" in captured.out
    assert (
        f"[FILE] CSV size: {output_file.stat().st_size} bytes"
        in captured.out
    )


@pytest.mark.parametrize(
    "vt_data",
    [
        {},
        {"data": {}},
        {"data": {"attributes": {"last_analysis_stats": {}}}},
    ],
)
def test_evaluate_vt_data_unavailable_is_not_clean(capsys, vt_data):
    """Missing VT data must not become zero detections."""
    result = evaluate_vt_data("8.8.8.8", vt_data)

    assert result == {"ip": "8.8.8.8", "malicious_engines": "N/A"}
    output = capsys.readouterr().out
    assert "[!] Error:" in output
    assert "VirusTotal: clean" not in output


@pytest.mark.parametrize("malicious", [-1, "0", None, True])
def test_evaluate_vt_data_rejects_invalid_counts(capsys, malicious):
    """Only non-negative integer engine counts should be accepted."""
    vt_data = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": malicious},
            },
        },
    }

    result = evaluate_vt_data("8.8.8.8", vt_data)

    assert result == {"ip": "8.8.8.8", "malicious_engines": "N/A"}
    assert "VirusTotal: clean" not in capsys.readouterr().out


@pytest.mark.parametrize("malicious", [0, 3])
def test_evaluate_vt_data_preserves_valid_counts(capsys, malicious):
    """Valid zero and positive detection counts should retain their meaning."""
    vt_data = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": malicious},
            },
        },
    }

    result = evaluate_vt_data("8.8.8.8", vt_data)

    assert result == {"ip": "8.8.8.8", "malicious_engines": malicious}
    output = capsys.readouterr().out
    if malicious == 0:
        assert "VirusTotal: clean" in output
    else:
        assert "3 engines flagged as malicious" in output


def test_main_exports_failed_vt_lookup_as_unavailable(tmp_path, monkeypatch):
    """A failed VT lookup must be exported as N/A rather than zero."""
    log_file = tmp_path / "auth.log"
    output_file = tmp_path / "results.csv"
    log_file.write_text(
        "sshd[1]: Failed password for root from 8.8.8.8 port 22 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv",
        [
            "logsentry",
            "--vt",
            "-l", str(log_file),
            "-t", "1",
            "-o", str(output_file),
        ],
    )

    with patch(
            "logsentry.main.check_ip_virustotal",
            return_value={},
    ) as check_vt:
        main()

    check_vt.assert_called_once_with("8.8.8.8", quiet=True)
    assert _csv_ip_results(output_file) == [
        ("8.8.8.8", "N/A"),
    ]


def test_main_continues_after_vt_timeout(tmp_path, monkeypatch):
    """A failed lookup must not prevent later lookups or CSV export."""
    log_file = tmp_path / "auth.log"
    output_file = tmp_path / "results.csv"
    log_file.write_text(
        "sshd[1]: Failed password for root from 8.8.8.8 port 22 ssh2\n"
        "sshd[2]: Failed password for root from 1.1.1.1 port 22 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv",
        [
            "logsentry",
            "--vt",
            "-l", str(log_file),
            "-t", "1",
            "-o", str(output_file),
        ],
    )

    successful_response = Mock(status_code=200)
    successful_response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 0},
            },
        },
    }

    with (
        patch(
            "logsentry.api.requests.get",
            side_effect=[
                requests.exceptions.Timeout("simulated timeout"),
                successful_response,
            ],
        ) as mock_get,
        patch("logsentry.main.time.sleep"),
    ):
        main()

    assert mock_get.call_count == 2
    assert _csv_ip_results(output_file) == [
        ("8.8.8.8", "N/A"),
        ("1.1.1.1", "0"),
    ]


def test_main_skips_multicast_but_keeps_csv_rows(tmp_path, monkeypatch):
    """Keep multicast results locally while querying VT only for public unicast."""
    log_file = tmp_path / "auth.log"
    output_file = tmp_path / "results.csv"
    log_file.write_text(
        "sshd[1]: Failed password for root from 224.0.0.1 port 22 ssh2\n"
        "sshd[2]: Failed password for root from 239.255.255.250 port 22 ssh2\n"
        "sshd[3]: Failed password for root from 8.8.8.8 port 22 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv",
        [
            "logsentry",
            "--vt",
            "-l", str(log_file),
            "-t", "1",
            "-o", str(output_file),
        ],
    )

    vt_data = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 0},
            },
        },
    }

    with (
        patch(
            "logsentry.main.check_ip_virustotal",
            return_value=vt_data,
        ) as check_vt,
        patch("logsentry.main.time.sleep") as sleep,
    ):
        main()

    check_vt.assert_called_once_with("8.8.8.8", quiet=True)
    sleep.assert_not_called()
    assert _csv_ip_results(output_file) == [
        ("224.0.0.1", "N/A"),
        ("239.255.255.250", "N/A"),
        ("8.8.8.8", "0"),
    ]


@pytest.mark.parametrize("window_seconds", [None, 60])
@pytest.mark.parametrize(
    "output_kind",
    ["same_path", "relative_path", "symlink", "hardlink"],
)
def test_main_rejects_output_pointing_to_input(
        tmp_path, monkeypatch, capsys, window_seconds, output_kind,
):
    """Reject equivalent output paths without changing the input log."""
    log_file = tmp_path / "auth.log"
    content = (
        "Jul 20 08:00:00 srv sshd[1]: "
        "Failed password for root from 8.8.8.8 port 22 ssh2\n"
    )
    log_file.write_text(content, encoding="utf-8")

    if output_kind == "same_path":
        output = str(log_file)
    elif output_kind == "relative_path":
        monkeypatch.chdir(tmp_path)
        output = "./auth.log"
    elif output_kind == "symlink":
        output_file = tmp_path / "results.csv"
        output_file.symlink_to(log_file)
        output = str(output_file)
    else:
        import os

        output_file = tmp_path / "results.csv"
        os.link(log_file, output_file)
        output = str(output_file)

    argv = [
        "logsentry",
        "-l", str(log_file),
        "-t", "1",
        "-o", output,
    ]
    if window_seconds is not None:
        argv.extend(["--window", str(window_seconds)])
    monkeypatch.setattr("sys.argv", argv)

    with (
        patch("logsentry.main.analyze_log") as extract,
        patch("logsentry.main.check_ip_virustotal") as check_vt,
        patch("logsentry.reporter.export_to_csv") as export,
    ):
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 2
    assert (
            "[ERROR] --output must not refer to the input log file"
            in capsys.readouterr().err
    )
    extract.assert_not_called()
    check_vt.assert_not_called()
    export.assert_not_called()
    assert log_file.read_text(encoding="utf-8") == content


@pytest.mark.parametrize("flag", ["-t", "--threshold"])
@pytest.mark.parametrize("threshold", ["0", "-1"])
def test_main_rejects_invalid_threshold_without_window(
        monkeypatch, capsys, flag, threshold,
):
    """Reject non-positive thresholds before reading or querying VT."""
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", "auth.log", flag, threshold],
    )

    with (
        patch("logsentry.main.analyze_log") as extract,
        patch("logsentry.main.check_ip_virustotal") as check_vt,
    ):
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 2
    extract.assert_not_called()
    check_vt.assert_not_called()
    assert (
            "[ERROR] --threshold must be positive"
            in capsys.readouterr().err
    )


def test_main_rejects_missing_vt_api_key(monkeypatch, capsys):
    """Missing credentials must fail before reading or querying VT."""
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", "auth.log", "--vt"],
    )

    with (
        patch("logsentry.main.analyze_log") as extract,
        patch("logsentry.main.check_ip_virustotal") as check_vt,
    ):
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 2
    extract.assert_not_called()
    check_vt.assert_not_called()

    captured = capsys.readouterr()
    assert (
            "[ERROR] VT_API_KEY environment variable is not set."
            in captured.err
    )
    assert "local analysis" in captured.err
@pytest.mark.parametrize("window_seconds", [None, 60])
@pytest.mark.parametrize(
    "error",
    [
        FileNotFoundError("missing log"),
        PermissionError("permission denied"),
        IsADirectoryError("path is a directory"),
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte"),
    ],
    ids=["missing", "permission", "directory", "encoding"],
)
def test_main_reports_log_read_errors(
    monkeypatch, capsys, window_seconds, error,
):
    """Both real parsing paths must report read errors without continuing."""
    argv = ["logsentry", "-l", "auth.log"]
    if window_seconds is not None:
        argv.extend(["--window", str(window_seconds)])
    monkeypatch.setattr("sys.argv", argv)

    with (
        patch("logsentry.main.check_ip_virustotal") as check_vt,
        patch("builtins.open", side_effect=error) as open_log,
    ):
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 1
    open_log.assert_called_once_with("auth.log", "r", encoding="utf-8")
    check_vt.assert_not_called()

    captured = capsys.readouterr()
    assert "[ERROR] Cannot read log file 'auth.log':" in captured.err
    assert str(error) in captured.err
    assert "Found " not in captured.out

def test_main_reports_csv_write_failure(monkeypatch, capsys):
    """A failed export must exit unsuccessfully without announcing success."""
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", "auth.log", "-o", "results.csv"],
    )

    with (
        patch(
            "logsentry.main.analyze_log",
            return_value=[_summary("8.8.8.8")],
        ),
        patch(
            "logsentry.reporter.export_to_csv",
            side_effect=PermissionError("permission denied"),
        ) as export,
        patch("logsentry.main.check_ip_virustotal") as check_vt,
    ):
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 1
    export.assert_called_once_with(
        [{
            "ip": "8.8.8.8",
            "malicious_engines": "N/A",
            "total_attempts": 1,
            "users": '{"root": 1}',
            "first_seen": "",
            "last_seen": "",
            "window_start": "",
            "window_end": "",
            "window_attempts": "",
            "window_users": "",
        }],
        "results.csv",
    )
    check_vt.assert_not_called()

    captured = capsys.readouterr()
    assert (
        "[ERROR] Cannot write CSV file 'results.csv': permission denied"
        in captured.err
    )
    assert "Results exported" not in captured.out

def test_main_saves_completed_results_when_interrupted(
    tmp_path, monkeypatch, capsys,
):
    """Ctrl+C should save completed lookups, then exit with status 130."""
    output_file = tmp_path / "partial.csv"
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv",
        [
            "logsentry",
            "--vt",
            "-l", "auth.log",
            "-t", "1",
            "-o", str(output_file),
        ],
    )

    vt_data = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 0},
            },
        },
    }

    with (
        patch(
            "logsentry.main.analyze_log",
            return_value=[_summary("8.8.8.8"), _summary("1.1.1.1")],
        ),
        patch(
            "logsentry.main.check_ip_virustotal",
            return_value=vt_data,
        ) as check_vt,
        patch(
            "logsentry.main.time.sleep",
            side_effect=KeyboardInterrupt,
        ),
        patch(
            "logsentry.main.time.monotonic",
            side_effect=[100.0, 165.0],
        ),
    ):
        try:
            main()
        except KeyboardInterrupt:
            pytest.fail("Ctrl+C escaped before saving completed results")
        except SystemExit as exc:
            assert exc.code == 130
        else:
            pytest.fail("Cancellation must exit with status 130")

    check_vt.assert_called_once_with("8.8.8.8", quiet=True)
    assert _csv_ip_results(output_file) == [
        ("8.8.8.8", "0"),
    ]
    captured = capsys.readouterr()
    assert "[WARN] Interrupted by user." in captured.err
    assert "[DONE] Elapsed time: 0:01:05" in captured.out
    assert (
        f"[FILE] CSV size: {output_file.stat().st_size} bytes"
        in captured.out
    )
    assert captured.out.index("Results exported") < captured.out.index(
        "[DONE] Elapsed time:"
    )

def test_main_interrupt_without_output_exits_130(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", "auth.log", "-t", "1", "--vt"],
    )
    vt_data = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 0},
            },
        },
    }

    with (
        patch("logsentry.main.analyze_log", return_value=[_summary("8.8.8.8"), _summary("1.1.1.1")]),
        patch("logsentry.main.check_ip_virustotal", return_value=vt_data) as check_vt,
        patch("logsentry.main.time.sleep", side_effect=KeyboardInterrupt),
    ):
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 130
    check_vt.assert_called_once_with("8.8.8.8", quiet=True)


def test_second_interrupt_during_csv_export_propagates(
    tmp_path, monkeypatch,
):
    output_file = tmp_path / "partial.csv"
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", "auth.log", "-t", "1", "--vt", "-o", str(output_file)],
    )
    vt_data = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 0},
            },
        },
    }

    with (
        patch("logsentry.main.analyze_log", return_value=[_summary("8.8.8.8"), _summary("1.1.1.1")]),
        patch("logsentry.main.check_ip_virustotal", return_value=vt_data),
        patch("logsentry.main.time.sleep", side_effect=KeyboardInterrupt),
        patch(
            "logsentry.reporter.export_to_csv",
            side_effect=KeyboardInterrupt,
        ) as export,
    ):
        with pytest.raises(KeyboardInterrupt):
            main()

    export.assert_called_once_with(
        [{
            "ip": "8.8.8.8",
            "malicious_engines": 0,
            "total_attempts": 1,
            "users": '{"root": 1}',
            "first_seen": "",
            "last_seen": "",
            "window_start": "",
            "window_end": "",
            "window_attempts": "",
            "window_users": "",
        }],
        str(output_file),
    )
@pytest.mark.parametrize(
    "vt_data, expected_engines",
    [
        pytest.param(
            {"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}},
            "0",
            id="vt-success",
        ),
        pytest.param({}, "N/A", id="vt-unavailable"),
    ],
)
def test_main_exports_context_without_changing_vt_lookup(
    tmp_path, monkeypatch, capsys, vt_data, expected_engines,
):
    import csv
    import json

    log_file = tmp_path / "auth.log"
    output_file = tmp_path / "results.csv"
    log_file.write_text(
        "2026-07-20T08:00:00 srv sshd[1]: Failed password for root "
        "from 8.8.8.8 port 45001 ssh2\n"
        "2026-07-20T08:00:01 srv sshd[2]: Invalid user admin from 8.8.8.8\n"
        "2026-07-20T08:00:03 srv sshd[2]: Failed password for invalid user "
        "admin from 8.8.8.8 port 45002 ssh2\n"
        "2026-07-20T08:00:10 srv sshd[3]: Failed password for root "
        "from 8.8.8.8 port 45003 ssh2\n"
        "2026-07-20T08:10:00 srv sshd[4]: Failed password for guest "
        "from 8.8.8.8 port 45004 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv",
        [
            "logsentry",
            "--vt",
            "-l", str(log_file),
            "-t", "3",
            "-w", "60",
            "-o", str(output_file),
        ],
    )

    with (
        patch(
            "logsentry.main.check_ip_virustotal",
            return_value=vt_data,
        ) as check_vt,
        patch("logsentry.main.time.sleep") as sleep,
    ):
        main()

    check_vt.assert_called_once_with("8.8.8.8", quiet=True)
    sleep.assert_not_called()

    with output_file.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    row = rows[0]
    assert row["ip"] == "8.8.8.8"
    assert row["malicious_engines"] == expected_engines
    assert row["total_attempts"] == "4"
    assert json.loads(row["users"]) == {"root": 2, "admin": 1, "guest": 1}
    assert row["first_seen"] == "2026-07-20T08:00:00"
    assert row["last_seen"] == "2026-07-20T08:10:00"
    assert row["window_start"] == "2026-07-20T08:00:00"
    assert row["window_end"] == "2026-07-20T08:00:10"
    assert row["window_attempts"] == "3"
    assert json.loads(row["window_users"]) == {"root": 2, "admin": 1}

    captured = capsys.readouterr()
    assert "Global attempts  4" in captured.out
    assert "Window attempts  3" in captured.out

def test_main_help_shows_eye_version_and_grouped_options(
    monkeypatch, capsys,
):
    from importlib.metadata import version

    monkeypatch.setattr("sys.argv", ["logsentry", "--help"])
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setenv("TERM", "xterm")

    with pytest.raises(SystemExit) as exc:
        monkeypatch.delenv("NO_COLOR", raising=False)
        main()

    assert exc.value.code == 0
    output = capsys.readouterr().out

    assert output.startswith("\n")
    assert "__..---..__" in output
    assert f"LogSentry v{version('logsentry')}" in output
    assert "INPUT AND DETECTION" in output
    assert "VIRUSTOTAL AND DISPLAY" in output
    assert "OUTPUT" in output
    assert "EXAMPLES" in output
    assert "--vt" in output
    assert "--vt-premium" in output
    assert "\x1b[36mINPUT AND DETECTION:\x1b[0m" in output


def test_main_interactive_scan_separates_banner_from_command(
    monkeypatch, capsys,
):
    """Leave a blank line before the interactive execution banner."""
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", "auth.log"],
    )
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setenv("TERM", "xterm")

    with patch("logsentry.main.analyze_log", return_value=[]):
        main()

    output = capsys.readouterr().out
    assert output.startswith("\n")
    assert "__..---..__" in output
    assert output.index("__..---..__") < output.index("[SCAN] ANALYSIS")


def test_main_redirected_output_has_no_decorative_banner(
    monkeypatch, capsys,
):
    monkeypatch.setattr(
        "sys.argv",
        ["logsentry", "-l", "auth.log"],
    )
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)

    with patch("logsentry.main.analyze_log", return_value=[]):
        main()

    output = capsys.readouterr().out

    assert "[SCAN] ANALYSIS" in output
    assert "__..---..__" not in output
    assert "/ ___|" not in output
    assert "\x1b" not in output

@pytest.mark.parametrize("premium", [False, True])
def test_main_displays_vt_inside_boxes_and_preserves_delays(
    monkeypatch, capsys, premium,
):
    from unittest.mock import call

    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)

    argv = ["logsentry", "-l", "auth.log", "-t", "1"]
    argv.append("--vt-premium" if premium else "--vt")
    monkeypatch.setattr("sys.argv", argv)

    def response(malicious):
        return {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": malicious},
                },
            },
        }

    with (
        patch(
            "logsentry.main.analyze_log",
            return_value=[_summary("8.8.8.8"), _summary("1.1.1.1")],
        ),
        patch(
            "logsentry.main.check_ip_virustotal",
            side_effect=[response(0), response(3)],
        ) as check_vt,
        patch("logsentry.main.time.sleep") as sleep,
    ):
        main()

    assert check_vt.call_args_list == [
        call("8.8.8.8", quiet=True),
        call("1.1.1.1", quiet=True),
    ]

    if premium:
        sleep.assert_not_called()
    else:
        assert sleep.call_args_list == [call(1)] * 15

    output = capsys.readouterr().out
    lines = output.splitlines()

    for ip, expected in [
        ("8.8.8.8", "0 engines flagged"),
        ("1.1.1.1", "3 engines flagged"),
    ]:
        start = next(
            index for index, line in enumerate(lines)
            if f"[IP] {ip}" in line
        )
        end = next(
            index for index in range(start + 1, len(lines))
            if lines[index].startswith("+")
        )
        box = "\n".join(lines[start:end + 1])

        assert any(
            "VirusTotal" in line and expected in line
            for line in box.splitlines()
        )

    assert output.count("[IP] 8.8.8.8") == 1
    assert output.count("[IP] 1.1.1.1") == 1
    assert "\x1b" not in output
    assert "\r" not in output
    assert "VirusTotal: clean" not in output
