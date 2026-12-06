import csv
from unittest.mock import call, patch

import pytest

from logsentry.main import main


VT_RESPONSE = {
    "data": {"attributes": {"last_analysis_stats": {"malicious": 1}}},
}


@pytest.fixture
def scan_files(tmp_path, monkeypatch):
    """Make sample truncation, correlation, windows and IP order observable."""
    log_file = tmp_path / "auth.log"
    output_file = tmp_path / "results.csv"
    log_file.write_text(
        "unrecognized record\n"
        "2026-07-20T08:00:00 srv sshd[10]: "
        "Invalid user admin from 8.8.8.8 port 45010\n"
        "2026-07-20T08:00:01 srv sshd[20]: "
        "Failed password for root from 1.1.1.1 port 45020 ssh2\n"
        "2026-07-20T08:00:02 srv sshd[10]: "
        "Failed password for invalid user admin from 8.8.8.8 port 45010 ssh2\n"
        "2026-07-20T08:00:03 srv sshd[11]: "
        "Failed password for root from 8.8.8.8 port 45011 ssh2\n"
        "2026-07-20T08:00:04 srv sshd[12]: "
        "Failed password for root from 8.8.8.8 port 45012 ssh2\n"
        "2026-07-20T08:00:05 srv sshd[13]: "
        "Failed password for root from 8.8.8.8 port 45013 ssh2\n"
        "2026-07-20T08:00:06 srv sshd[14]: "
        "Failed password for root from 8.8.8.8 port 45014 ssh2\n"
        "2026-07-20T08:00:07 srv sshd[15]: "
        "Failed password for root from 8.8.8.8 port 45015 ssh2\n"
        "2026-07-20T08:00:08 srv sshd[16]: "
        "Failed password for root from 8.8.8.8 port 45016 ssh2\n"
        "2026-07-20T08:00:09 srv sshd[21]: "
        "Failed password for guest from 1.1.1.1 port 45021 ssh2\n"
        "sshd[17]: Failed password for root from 8.8.8.8 port 45017 ssh2\n"
        "2026-07-20T08:00:10 srv sshd[30]: "
        "Failed password for backup from 10.0.0.1 port 45030 ssh2\n"
        "2026-07-20T08:00:11 srv sshd[31]: "
        "Failed password for root from 10.0.0.1 port 45031 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    monkeypatch.setattr("sys.stderr.isatty", lambda: False)
    monkeypatch.setattr("logsentry.main.time.monotonic", lambda: 100.0)
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    return log_file, output_file


def _argv(log_file, output_file, *options):
    return [
        "logsentry", "-l", str(log_file), "-t", "2",
        "-o", str(output_file), *options,
    ]


def _csv_rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        assert reader.fieldnames == [
            "ip", "malicious_engines", "total_attempts", "users",
            "first_seen", "last_seen", "window_start", "window_end",
            "window_attempts", "window_users",
        ]
        return list(reader)


def _first_ip_context(output, ip):
    """Isolate the first local box, including in local-first presentation."""
    return output.split(f"[IP] {ip}", 1)[1].split("[IP]", 1)[0]


@pytest.mark.parametrize(
    "options, shown",
    [
        (["-e"], 5),
        (["--evidence"], 5),
        (["--evidence-all"], 8),
        (["-e", "--evidence-all"], 8),
        (["--evidence-all", "--evidence"], 8),
    ],
)
def test_evidence_flags_select_sample_or_all_without_changing_csv(
    scan_files, monkeypatch, capsys, options, shown,
):
    """All wins regardless of argument order; sample slots count attempts."""
    log_file, output_file = scan_files
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr("sys.argv", _argv(log_file, output_file, *options))

    with (
        patch("logsentry.main.check_ip_virustotal") as query,
        patch("logsentry.main.time.sleep") as sleep,
    ):
        main()

    output = capsys.readouterr().out
    context = _first_ip_context(output, "8.8.8.8")
    assert f"{shown} of 8 attempts" in context
    assert "Line 2 " in context
    assert "Line 4 " in context
    assert "1 attempt (correlated entries)" in context
    assert ("Line 12 " in context) == (shown == 8)
    assert output.count("[EVIDENCE] LOCAL EVIDENCE") == 3
    assert [(r["ip"], r["total_attempts"], r["malicious_engines"])
            for r in _csv_rows(output_file)] == [
        ("8.8.8.8", "8", "N/A"),
        ("1.1.1.1", "2", "N/A"),
        ("10.0.0.1", "2", "N/A"),
    ]
    assert "\x1b" not in output
    assert "\r" not in output
    assert output.isascii()
    query.assert_not_called()
    sleep.assert_not_called()


def test_evidence_request_does_not_leak_into_a_subsequent_default_scan(
    scan_files, monkeypatch, capsys,
):
    """Both the parser defaults and normal output must stay evidence-free."""
    log_file, output_file = scan_files
    with patch("logsentry.main.check_ip_virustotal") as query:
        monkeypatch.setattr("sys.argv", _argv(log_file, output_file, "-e"))
        main()
        detailed = capsys.readouterr().out
        detailed_csv = output_file.read_bytes()

        monkeypatch.setattr("sys.argv", _argv(log_file, output_file))
        main()
        normal = capsys.readouterr().out

    assert "[EVIDENCE] LOCAL EVIDENCE" in detailed
    assert "[EVIDENCE]" not in normal
    assert "Line 2 " not in normal
    assert output_file.read_bytes() == detailed_csv
    query.assert_not_called()


@pytest.mark.parametrize(
    "mode",
    [
        [],
        ["--local-first"],
        ["--vt"],
        ["--vt", "--local-first"],
        ["--vt-premium"],
        ["--vt-premium", "--local-first"],
    ],
)
def test_evidence_composes_with_all_lookup_and_display_modes(
    scan_files, monkeypatch, capsys, mode,
):
    """Source records appear once; eligibility, order and delays stay unchanged."""
    log_file, output_file = scan_files
    monkeypatch.setattr("sys.argv", _argv(log_file, output_file, "-e", *mode))

    with (
        patch("logsentry.main.check_ip_virustotal", return_value=VT_RESPONSE) as query,
        patch("logsentry.main.time.sleep") as sleep,
    ):
        main()

    output = capsys.readouterr().out
    enriched = "--vt" in mode or "--vt-premium" in mode
    assert output.count("[EVIDENCE] LOCAL EVIDENCE") == 3
    assert output.count("Line 13 ") == 1
    assert query.call_args_list == (
        [call("8.8.8.8", quiet=True), call("1.1.1.1", quiet=True)]
        if enriched else []
    )
    assert sleep.call_args_list == [call(1)] * (30 if "--vt" in mode else 0)
    engines = "1" if enriched else "N/A"
    assert [(r["ip"], r["malicious_engines"]) for r in _csv_rows(output_file)] == [
        ("8.8.8.8", engines), ("1.1.1.1", engines), ("10.0.0.1", "N/A"),
    ]
    if enriched and "--local-first" in mode:
        assert output.index("Line 13 ") < output.index("[VT] VIRUSTOTAL LOOKUPS")


@pytest.mark.parametrize(
    "option, shown", [("-e", 5), ("--evidence-all", 6)],
)
def test_cli_window_evidence_excludes_outside_and_undated_attempts(
    scan_files, monkeypatch, capsys, option, shown,
):
    """Window samples retain their pair, including its earlier source line."""
    log_file, output_file = scan_files
    monkeypatch.setattr(
        "sys.argv",
        _argv(
            log_file, output_file, option,
            "--ip", "8.8.8.8", "-t", "5", "-w", "5",
        ),
    )

    with patch("logsentry.main.check_ip_virustotal") as query:
        main()

    output = capsys.readouterr().out
    assert "Selected window" in output
    assert f"{shown} of 6 attempts" in output
    assert "Line 2 " in output
    assert "Line 4 " in output
    assert "Line 10 " not in output
    assert "Line 12 " not in output
    rows = _csv_rows(output_file)
    assert [(r["ip"], r["total_attempts"], r["window_attempts"]) for r in rows] == [
        ("8.8.8.8", "8", "6"),
    ]
    query.assert_not_called()


def test_cli_ip_filters_limit_evidence_and_external_queries(
    scan_files, monkeypatch, capsys,
):
    """A filtered-out IP must not appear through source output or enrichment."""
    log_file, output_file = scan_files
    monkeypatch.setattr(
        "sys.argv",
        _argv(
            log_file, output_file, "--evidence-all", "--vt-premium",
            "--ip", "10.0.0.1", "--ip", "1.1.1.1", "--ip", "1.1.1.1",
        ),
    )

    with patch("logsentry.main.check_ip_virustotal", return_value=VT_RESPONSE) as query:
        main()

    output = capsys.readouterr().out
    assert output.count("[EVIDENCE] LOCAL EVIDENCE") == 2
    assert "8.8.8.8" not in output
    assert "Line 3 " in output
    assert "Line 13 " in output
    assert [(r["ip"], r["malicious_engines"]) for r in _csv_rows(output_file)] == [
        ("1.1.1.1", "1"), ("10.0.0.1", "N/A"),
    ]
    query.assert_called_once_with("1.1.1.1", quiet=True)


@pytest.mark.parametrize("local_first", [False, True])
@pytest.mark.parametrize("stage", ["first-query", "wait", "second-query"])
def test_cancellation_with_evidence_exports_only_completed_ips(
    scan_files, monkeypatch, capsys, local_first, stage,
):
    """Displaying evidence never marks an interrupted or pending lookup complete."""
    log_file, output_file = scan_files
    options = ["--evidence-all", "--vt"]
    if local_first:
        options.append("--local-first")
    monkeypatch.setattr("sys.argv", _argv(log_file, output_file, *options))

    def query(ip, *, quiet):
        assert quiet is True
        if stage == "first-query" or stage == "second-query" and ip == "1.1.1.1":
            raise KeyboardInterrupt
        return {}

    def wait(_seconds):
        if stage == "wait":
            raise KeyboardInterrupt

    with (
        patch("logsentry.main.check_ip_virustotal", side_effect=query),
        patch("logsentry.main.time.sleep", side_effect=wait),
    ):
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 130
    output = capsys.readouterr().out
    assert "[EVIDENCE] LOCAL EVIDENCE" in output
    if stage == "first-query":
        assert not output_file.exists()
    else:
        assert [(r["ip"], r["malicious_engines"]) for r in _csv_rows(output_file)] == [
            ("8.8.8.8", "N/A"),
        ]


@pytest.mark.parametrize("option", ["-e", "--evidence-all"])
def test_evidence_without_qualifying_ips_never_queries_or_creates_csv(
    scan_files, monkeypatch, capsys, option,
):
    """Requesting detail cannot bypass a threshold or generate empty exports."""
    log_file, output_file = scan_files
    monkeypatch.setattr(
        "sys.argv", _argv(log_file, output_file, option, "-t", "9", "--vt"),
    )

    with patch("logsentry.main.check_ip_virustotal") as query:
        main()

    assert "Found 0 unique IPs." in capsys.readouterr().out
    assert not output_file.exists()
    query.assert_not_called()


@pytest.mark.parametrize("vt_mode", ["--vt", "--vt-premium"])
def test_evidence_does_not_remove_explicit_vt_credential_requirement(
    scan_files, monkeypatch, capsys, vt_mode,
):
    """Evidence is local detail, not an alternative to requested VT credentials."""
    log_file, output_file = scan_files
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr(
        "sys.argv", _argv(log_file, output_file, "-e", vt_mode),
    )

    with patch("logsentry.main.analyze_log") as analyze:
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 2
    analyze.assert_not_called()
    assert "VT_API_KEY" in capsys.readouterr().err
    assert not output_file.exists()


def test_help_explains_evidence_options_and_all_mode_cost(monkeypatch, capsys):
    """Users must be able to discover sampling and the explicit all-mode cost."""
    monkeypatch.setattr("sys.argv", ["logsentry", "--help"])
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "--evidence" in output
    assert "--evidence-all" in output
    assert "memory" in output.lower()
