import csv
from datetime import datetime
from unittest.mock import call, patch

import pytest

from logsentry.main import main
from logsentry.parser import analyze_log


@pytest.fixture
def scan_files(tmp_path, monkeypatch):
    """Keep global counts and inclusive-window counts independently checkable."""
    log_file = tmp_path / "auth.log"
    output_file = tmp_path / "results.csv"
    log_file.write_text(
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed password for root from 8.8.8.8 port 45001 ssh2\n"
        "2026-07-20T08:00:10 srv sshd[2]: "
        "Failed password for admin from 1.1.1.1 port 45002 ssh2\n"
        "2026-07-20T08:00:20 srv sshd[3]: "
        "Failed password for backup from 10.0.0.1 port 45003 ssh2\n"
        "2026-07-20T08:00:40 srv sshd[4]: "
        "Failed password for root from 10.0.0.1 port 45004 ssh2\n"
        "2026-07-20T08:01:00 srv sshd[5]: "
        "Failed password for admin from 8.8.8.8 port 45005 ssh2\n"
        "2026-07-20T08:01:11 srv sshd[6]: "
        "Failed password for admin from 1.1.1.1 port 45006 ssh2\n"
        "2026-07-20T08:02:12 srv sshd[7]: "
        "Failed password for guest from 1.1.1.1 port 45007 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    monkeypatch.setattr("sys.stderr.isatty", lambda: False)
    monkeypatch.delenv("VT_API_KEY", raising=False)
    return log_file, output_file


def _argv(log_file, output_file, *options):
    return [
        "logsentry",
        "-l", str(log_file),
        "-t", "2",
        "-o", str(output_file),
        *options,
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


@pytest.mark.parametrize(
    "ip_filter, expected",
    [
        (None, [("8.8.8.8", 2), ("1.1.1.1", 3), ("10.0.0.1", 2)]),
        (set(), []),
        ({"1.1.1.1"}, [("1.1.1.1", 3)]),
        ({"10.0.0.1"}, [("10.0.0.1", 2)]),
        ({"1.1.1.1", "8.8.8.8"}, [("8.8.8.8", 2), ("1.1.1.1", 3)]),
        ({"9.9.9.9"}, []),
    ],
)
def test_parser_filters_without_changing_counts_or_order(
    scan_files, ip_filter, expected,
):
    """A missing filter means all IPs; an explicit empty filter means none."""
    log_file, _ = scan_files

    summaries = analyze_log(str(log_file), threshold=2, ip_filter=ip_filter)

    assert [(s.ip, s.total_attempts) for s in summaries] == expected


@pytest.mark.parametrize(
    "ip_filter, threshold, window_seconds, expected",
    [
        ({"8.8.8.8"}, 3, None, []),
        ({"1.1.1.1"}, 2, 60, []),
        ({"8.8.8.8", "1.1.1.1", "10.0.0.1"}, 2, 60,
         [("8.8.8.8", 2, 2), ("10.0.0.1", 2, 2)]),
    ],
)
def test_parser_ip_filter_never_bypasses_threshold_or_window(
    scan_files, ip_filter, threshold, window_seconds, expected,
):
    """Selecting an IP must not turn it into an unconditional result."""
    log_file, _ = scan_files

    summaries = analyze_log(
        str(log_file),
        threshold,
        window_seconds=window_seconds,
        ip_filter=ip_filter,
    )

    assert [
        (s.ip, s.total_attempts, s.window.attempts if s.window else None)
        for s in summaries
    ] == expected


def test_parser_filtered_correlation_keeps_original_attempt_semantics(
    tmp_path,
):
    """Two related source lines still count once after applying the filter."""
    log_file = tmp_path / "correlated.log"
    log_file.write_text(
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Invalid user admin from 1.1.1.1 port 45001\n"
        "2026-07-20T08:00:01 srv sshd[2]: "
        "Failed password for root from 8.8.8.8 port 45002 ssh2\n"
        "2026-07-20T08:00:02 srv sshd[1]: "
        "Failed password for invalid user admin from 1.1.1.1 port 45001 ssh2\n"
        "2026-07-20T08:00:03 srv sshd[3]: "
        "Failed password for root from 1.1.1.1 port 45003 ssh2\n",
        encoding="utf-8",
    )

    summaries = analyze_log(
        str(log_file), threshold=2, ip_filter={"1.1.1.1"},
    )

    assert len(summaries) == 1
    summary = summaries[0]
    assert summary.ip == "1.1.1.1"
    assert summary.total_attempts == 2
    assert summary.users == {"admin": 1, "root": 1}
    assert summary.first_seen == datetime(2026, 7, 20, 8, 0, 2)
    assert summary.last_seen == datetime(2026, 7, 20, 8, 0, 3)


def test_parser_excluded_ip_cannot_trigger_mixed_timestamp_error(tmp_path):
    """Window validation must apply to the requested IPs, not unrelated ones."""
    log_file = tmp_path / "mixed.log"
    log_file.write_text(
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed password for root from 8.8.8.8 port 45001 ssh2\n"
        "2026-07-20T08:00:01Z srv sshd[2]: "
        "Failed password for root from 8.8.8.8 port 45002 ssh2\n"
        "2026-07-20T08:00:02 srv sshd[3]: "
        "Failed password for admin from 1.1.1.1 port 45003 ssh2\n",
        encoding="utf-8",
    )

    summaries = analyze_log(
        str(log_file),
        threshold=1,
        window_seconds=60,
        ip_filter={"1.1.1.1"},
    )

    assert [(s.ip, s.window.attempts) for s in summaries] == [
        ("1.1.1.1", 1),
    ]


def test_cli_single_ip_limits_output_and_csv_without_enabling_vt(
    scan_files, monkeypatch, capsys,
):
    """An API key must not turn a filtered local scan into enrichment."""
    log_file, output_file = scan_files
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv", _argv(log_file, output_file, "--ip", "1.1.1.1"),
    )

    with patch("logsentry.main.check_ip_virustotal") as query:
        main()

    rows = _csv_rows(output_file)
    assert [(r["ip"], r["total_attempts"], r["malicious_engines"]) for r in rows] == [
        ("1.1.1.1", "3", "N/A"),
    ]
    output = capsys.readouterr().out
    assert "[IP] 1.1.1.1" in output
    assert "[IP] 8.8.8.8" not in output
    assert "[IP] 10.0.0.1" not in output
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
def test_cli_repeated_filters_preserve_order_eligibility_and_modes(
    scan_files, monkeypatch, mode,
):
    """Neither argument order nor duplicate filters may reorder or repeat work."""
    log_file, output_file = scan_files
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv",
        _argv(
            log_file, output_file,
            "--ip", "10.0.0.1",
            "--ip", "8.8.8.8",
            "--ip", "8.8.8.8",
            *mode,
        ),
    )
    response = {
        "data": {"attributes": {"last_analysis_stats": {"malicious": 1}}},
    }

    with (
        patch("logsentry.main.check_ip_virustotal", return_value=response) as query,
        patch("logsentry.main.time.sleep") as sleep,
    ):
        main()

    enriched = "--vt" in mode or "--vt-premium" in mode
    engines = "1" if enriched else "N/A"
    assert [(r["ip"], r["malicious_engines"]) for r in _csv_rows(output_file)] == [
        ("8.8.8.8", engines),
        ("10.0.0.1", "N/A"),
    ]
    assert query.call_args_list == (
        [call("8.8.8.8", quiet=True)]
        if enriched else []
    )
    # Existing semantics wait after a public lookup while any results remain.
    assert sleep.call_args_list == [call(1)] * (15 if "--vt" in mode else 0)


@pytest.mark.parametrize(
    "options",
    [
        ["--ip", "9.9.9.9"],
        ["--ip", "8.8.8.8", "-t", "3"],
        ["--ip", "1.1.1.1", "-w", "60"],
    ],
)
def test_cli_no_matching_results_never_queries_or_creates_csv(
    scan_files, monkeypatch, capsys, options,
):
    """Absent IPs and rejected detection conditions must not leak other results."""
    log_file, output_file = scan_files
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr(
        "sys.argv", _argv(log_file, output_file, "--vt", *options),
    )

    with (
        patch("logsentry.main.check_ip_virustotal") as query,
        patch("logsentry.main.time.sleep") as sleep,
    ):
        main()

    output = capsys.readouterr().out
    assert "Found 0 unique IPs." in output
    assert "[IP]" not in output
    assert not output_file.exists()
    query.assert_not_called()
    sleep.assert_not_called()


@pytest.mark.parametrize("mode", [[], ["--vt"], ["--vt-premium", "--local-first"]])
def test_ipv6_enrichment_only_sends_public_normalized_ips(scan_files, monkeypatch, mode):
    log_file, output_file = scan_files
    local = [
        "::", "::1", "fe80::1", "fd00::1", "ff02::1", "2001:db8::1",
        "3fff::1", "fec0::1", "4000::1", "::192.0.2.1", "::ffff:10.0.0.1",
    ]
    sources = [
        "2606:4700:4700:0:0:0:0:1111", "2606:4700:4700::1111",
        "::ffff:8.8.8.8", "8.8.8.8", *local,
    ]
    log_file.write_text("".join(
        f"sshd[1]: Failed password for admin from {ip} port 4321 ssh2\n"
        for ip in sources
    ), encoding="utf-8")
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr("sys.argv", _argv(log_file, output_file, "-t", "1", "-e", *mode))

    with patch("logsentry.api.requests.get") as get, patch("logsentry.main.time.sleep"):
        get.return_value.status_code = 200
        get.return_value.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 2}}},
        }
        main()

    public = ["2606:4700:4700::1111", "8.8.8.8"]
    expected = [
        call(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"accept": "application/json", "x-apikey": "fake_key"},
            timeout=(5, 20),
        )
        for ip in public
    ]
    assert get.call_args_list == (expected if mode else [])
    with output_file.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == len(sources)
    for row in rows:
        expected_engines = "2" if mode and row["ip"] in public else "N/A"
        assert row["malicious_engines"] == expected_engines


def test_cli_mixed_filters_normalize_before_analysis(scan_files, monkeypatch):
    log_file, output_file = scan_files
    with log_file.open("a", encoding="utf-8") as stream:
        stream.write(
            "2026-07-20T08:03:00 srv sshd[8]: Failed password for root from 2001:db8::a\n"
            "2026-07-20T08:04:00 srv sshd[9]: Failed password for root from 2001:DB8::A\n"
        )
    monkeypatch.setattr("sys.argv", _argv(
        log_file, output_file, "-w", "60",
        "--ip", "2001:0DB8:0:0:0:0:0:A", "--ip", "2001:DB8::A",
        "--ip", "::ffff:8.8.8.8", "--ip", "10.0.0.1", "--ip", "::1",
    ))

    with patch("logsentry.main.analyze_log", wraps=analyze_log) as analyze:
        main()

    assert analyze.call_args.kwargs["ip_filter"] == {
        "2001:db8::a", "8.8.8.8", "10.0.0.1", "::1",
    }
    assert [(r["ip"], r["window_attempts"]) for r in _csv_rows(output_file)] == [
        ("8.8.8.8", "2"), ("10.0.0.1", "2"), ("2001:db8::a", "2"),
    ]


@pytest.mark.parametrize(
    "value",
    [
        "999.1.1.1", "8.8.8", "008.8.8.8", "example.com", "8.8.8.0/24", "",
        "2001::db8::1", "2001:db8::/32", "fe80::1%eth0", "[::1]:22",
        "::ffff:008.8.8.8",
    ],
)
def test_cli_invalid_or_unsupported_ip_is_rejected_before_analysis(
    scan_files, monkeypatch, capsys, value,
):
    """Reject the entire selection if any filter is invalid."""
    log_file, output_file = scan_files
    monkeypatch.setattr(
        "sys.argv", _argv(log_file, output_file, "--ip", "8.8.8.8", "--ip", value),
    )

    with patch("logsentry.main.analyze_log") as analyze:
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 2
    analyze.assert_not_called()
    assert not output_file.exists()
    error = capsys.readouterr().err
    assert "--ip" in error
    assert "IPv4" in error
    assert "IPv6" in error
    assert "unrecognized arguments" not in error
