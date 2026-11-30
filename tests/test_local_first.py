import csv
from unittest.mock import call, patch

import pytest

from logsentry.main import main


IPS = ("8.8.8.8", "10.0.0.1", "1.1.1.1")


@pytest.fixture
def scan_files(tmp_path, monkeypatch):
    """Prepare real input and deterministic, redirected CLI output."""
    log_file = tmp_path / "auth.log"
    output_file = tmp_path / "results.csv"
    log_file.write_text(
        "".join(
            f"2026-07-20T08:00:00 srv sshd[{index}]: "
            f"Failed password for root from {ip} port 45001 ssh2\n"
            for index, ip in enumerate(IPS, start=1)
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    monkeypatch.setattr("logsentry.main.time.monotonic", lambda: 100.0)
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


@pytest.mark.parametrize("premium", [False, True])
def test_local_first_displays_all_context_before_querying(
    scan_files, monkeypatch, capsys, premium,
):
    """Expose every local summary before enrichment without repeating it."""
    log_file, output_file = scan_files
    options = ["--local-first"]
    if premium:
        options.append("--premium")
    monkeypatch.setattr(
        "sys.argv", _argv(log_file, output_file, *options),
    )
    output_parts = []
    queried = []

    def query(ip, *, quiet):
        assert quiet is True
        if not queried:
            output_parts.append(capsys.readouterr().out)
            before_query = output_parts[0]
            local_section = before_query.split(
                "[RESULTS] DETECTED IPs", 1,
            )[1].split("[VT] VIRUSTOTAL LOOKUPS", 1)[0]

            for address in IPS:
                assert local_section.count(f"[IP] {address}") == 1
            assert local_section.count("Global attempts") == 3
            assert "VirusTotal" not in local_section

        queried.append(ip)
        if ip == "8.8.8.8":
            return {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 0},
                    },
                },
            }
        return {}

    with (
        patch(
            "logsentry.main.check_ip_virustotal",
            side_effect=query,
        ),
        patch("logsentry.main.time.sleep") as sleep,
    ):
        main()

    assert queried == ["8.8.8.8", "1.1.1.1"]
    assert sleep.call_args_list == ([] if premium else [call(1)] * 15)
    assert _csv_results(output_file) == [
        ("8.8.8.8", "0"),
        ("10.0.0.1", "N/A"),
        ("1.1.1.1", "N/A"),
    ]

    output_parts.append(capsys.readouterr().out)
    output = "".join(output_parts)
    lookups = output.split("[VT] VIRUSTOTAL LOOKUPS", 1)[1]

    assert output.count("Global attempts") == 3
    assert "Global attempts" not in lookups
    assert "Users" not in lookups
    for address in IPS:
        assert lookups.count(f"[IP] {address}") == 1
    assert "0 engines flagged" in lookups
    assert "N/A - non-public IP" in lookups
    assert "N/A - valid data unavailable" in lookups
    assert "\x1b" not in output
    assert "\r" not in output


def test_local_first_with_no_vt_is_identical_to_local_mode(
    scan_files, monkeypatch, capsys,
):
    """The display-order option must have no effect when VT is disabled."""
    log_file, output_file = scan_files
    monkeypatch.delenv("VT_API_KEY", raising=False)
    outputs = []
    exports = []

    with (
        patch("logsentry.main.check_ip_virustotal") as query,
        patch("logsentry.main.time.sleep") as sleep,
    ):
        for options in [
            ["--no-vt"],
            ["--no-vt", "--local-first"],
        ]:
            monkeypatch.setattr(
                "sys.argv", _argv(log_file, output_file, *options),
            )
            main()
            outputs.append(capsys.readouterr())
            exports.append(output_file.read_bytes())

    query.assert_not_called()
    sleep.assert_not_called()
    assert outputs[0] == outputs[1]
    assert exports[0] == exports[1]
    assert "[VT] VIRUSTOTAL LOOKUPS" not in outputs[1].out
    assert _csv_results(output_file) == [
        (ip, "N/A") for ip in IPS
    ]


@pytest.mark.parametrize(
    "stage, expected",
    [
        ("first-query", []),
        ("wait", [("8.8.8.8", "N/A")]),
        (
            "second-query",
            [("8.8.8.8", "N/A"), ("10.0.0.1", "N/A")],
        ),
    ],
)
def test_local_first_cancellation_exports_only_completed_ips(
    scan_files, monkeypatch, capsys, stage, expected,
):
    """Displayed context is not a completed result awaiting export."""
    log_file, output_file = scan_files
    monkeypatch.setattr(
        "sys.argv",
        _argv(log_file, output_file, "--local-first"),
    )
    queried = []

    def query(ip, *, quiet):
        assert quiet is True
        queried.append(ip)
        if (
            stage == "first-query"
            or stage == "second-query" and ip == "1.1.1.1"
        ):
            raise KeyboardInterrupt
        return {}

    def wait(_seconds):
        if stage == "wait":
            raise KeyboardInterrupt

    with (
        patch(
            "logsentry.main.check_ip_virustotal",
            side_effect=query,
        ),
        patch("logsentry.main.time.sleep", side_effect=wait),
    ):
        with pytest.raises(SystemExit) as exc:
            main()

    assert exc.value.code == 130
    assert queried == (
        ["8.8.8.8", "1.1.1.1"]
        if stage == "second-query"
        else ["8.8.8.8"]
    )
    if expected:
        assert _csv_results(output_file) == expected
    else:
        assert not output_file.exists()

    output = capsys.readouterr().out
    local_section = output.split("[RESULTS] DETECTED IPs", 1)[1]
    local_section = local_section.split("[VT] VIRUSTOTAL LOOKUPS", 1)[0]
    for ip in IPS:
        assert f"[IP] {ip}" in local_section