import csv
import json
import os
from unittest.mock import patch

import pytest
import requests

from logsentry.main import main
from logsentry.parser import analyze_log


@pytest.fixture
def scan(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VT_API_KEY", "fake_key")
    (tmp_path / "auth.log").write_text(
        "Jul 20 08:00:00 srv sshd[1]: Invalid user admin from 8.8.8.8 port 42\n"
        "Jul 20 08:00:01 srv sshd[1]: Failed password for invalid user admin from 8.8.8.8 port 42 ssh2\n"
        "Jul 20 08:00:02 srv sshd[2]: Failed password for root from 2001:DB8::1\n"
        "Jul 20 08:00:03 srv sshd[3]: Failed password for root from 1.1.1.1\n",
        encoding="utf-8",
    )

    def run(*options):
        monkeypatch.setattr("sys.argv", ["logsentry", "-l", "auth.log", "-t", "1", *options])
        main()

    return run


def rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


@pytest.mark.parametrize("outputs", [
    ("-o", "a.json", "--output", "b.csv"),
    ("-o", "b.csv", "-o", "a.json"),
])
def test_both_formats_share_analysis_and_lookups(scan, tmp_path, capsys, outputs):
    response = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}}
    with patch("logsentry.main.analyze_log", wraps=analyze_log) as analyze, \
            patch("logsentry.main.check_ip_virustotal", return_value=response) as vt:
        scan(*outputs, "--vt-premium", "--local-first", "-w", "60", "-e",
             "--ip", "8.8.8.8", "--ip", "2001:DB8::1")
    analyze.assert_called_once()
    vt.assert_called_once_with("8.8.8.8", quiet=True)
    report = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))
    data = rows(tmp_path / "b.csv")
    meta = report["analysis"]
    assert meta["ip_filter"] == ["2001:db8::1", "8.8.8.8"]
    assert meta["threshold"] == 1 and meta["window_seconds"] == 60
    assert meta["assumed_year"] is not None and meta["evidence_mode"] == "sample"
    assert meta["virustotal_enabled"] is True and meta["interrupted"] is False
    first, second = report["results"]
    assert [first["ip"], second["ip"]] == [r["ip"] for r in data] == ["8.8.8.8", "2001:db8::1"]
    assert first["virustotal"] == {"status": "success", "malicious_engines": 0}
    assert second["virustotal"]["status"] == "non_public"
    sources = first["evidence"]["attempts"][0]["sources"]
    assert [s["line_number"] for s in sources] == [1, 2]
    assert "\n".join(s["text"] for s in sources) == data[0]["source_text"]
    out = capsys.readouterr().out
    for path, fmt in (("a.json", "JSON"), ("b.csv", "CSV")):
        assert f"Results exported to {path}" in out
        assert f"{fmt} size: {(tmp_path / path).stat().st_size} bytes" in out


@pytest.mark.parametrize("mode", [("--vt",), ("--vt-premium", "--local-first")])
def test_vt_error_keeps_credentials_out_of_cli_and_exports(scan, tmp_path, capsys, mode):
    """A failed lookup must not copy exception details into either report or stream."""
    with patch("logsentry.api.requests.get") as get:
        get.side_effect = requests.exceptions.Timeout("private diagnostic: fake_key")
        scan(*mode, "--ip", "8.8.8.8", "-e", "-o", "a.csv", "-o", "a.json")

    get.assert_called_once()
    key = get.call_args.kwargs["headers"]["x-apikey"]
    assert key == "fake_key"
    captured = capsys.readouterr()
    csv_text = (tmp_path / "a.csv").read_text(encoding="utf-8")
    json_text = (tmp_path / "a.json").read_text(encoding="utf-8")
    for output in (captured.out, captured.err, csv_text, json_text):
        assert key not in output
        assert "private diagnostic" not in output

    assert "N/A" in captured.out
    assert rows(tmp_path / "a.csv")[0]["malicious_engines"] == "N/A"
    assert json.loads(json_text)["results"][0]["virustotal"]["status"] == "error"


def test_rejected_link_does_not_block_other_reports(scan, tmp_path, capsys):
    link = tmp_path / "linked.json"
    link.symlink_to(tmp_path / "missing")
    with pytest.raises(SystemExit) as exc:
        scan("-o", "linked.json", "-o", "other.csv")
    assert exc.value.code == 1
    assert "Cannot write JSON file 'linked.json'" in capsys.readouterr().err
    assert link.is_symlink() and not link.exists()
    assert len(rows(tmp_path / "other.csv")) == 3


def test_terminal_escapes_controls_but_exports_preserve_evidence(scan, tmp_path, capsys):
    username = "josé\u202e"
    line = (
        f"2026-07-20T08:00:00 srv sshd-session[1]: Failed password for {username} "
        'from 192.0.2.42 port 42 ssh2\t"note, sample"'
    )
    (tmp_path / "auth.log").write_text(line + "\n", encoding="utf-8")
    scan("-e", "-o", "report.csv", "-o", "report.json")

    output = capsys.readouterr().out
    assert "\u202e" not in output and "\t" not in output
    assert r"jos\u00e9\u202e" in output
    assert r"ssh2\t" in output

    row, = rows(tmp_path / "report.csv")
    assert row["attempt_username"] == username
    assert row["source_text"] == line
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    attempt, = report["results"][0]["evidence"]["attempts"]
    assert attempt["username"] == username
    assert attempt["sources"] == [{"line_number": 1, "text": line}]


def test_json_only_local_summary(scan, tmp_path, capsys):
    scan("-o", "local.JSON")
    report = json.loads((tmp_path / "local.JSON").read_text(encoding="utf-8"))
    assert len(report["results"]) == 3
    assert all(r["evidence"] is None and r["virustotal"]["status"] == "disabled"
               for r in report["results"])
    assert "CSV size" not in capsys.readouterr().out


def test_multiple_destinations_same_format(scan, tmp_path):
    scan("-o", "a", "-o", "b.csv", "-o", "c.json", "-o", "d.json")
    assert len(rows(tmp_path / "a")) == 3
    assert (tmp_path / "a").read_bytes() == (tmp_path / "b.csv").read_bytes()
    assert (tmp_path / "c.json").read_bytes() == (tmp_path / "d.json").read_bytes()


@pytest.mark.parametrize("alias", ["./a.csv", "auth.log", "symlink.json", "hardlink.json"])
def test_output_conflicts_rejected_before_analysis(scan, tmp_path, alias):
    target = tmp_path / "a.csv"
    target.write_text("keep", encoding="utf-8")
    if alias == "symlink.json":
        (tmp_path / alias).symlink_to(target)
    elif alias == "hardlink.json":
        os.link(target, tmp_path / alias)
    with patch("logsentry.main.analyze_log", return_value=[]) as analyze:
        with pytest.raises(SystemExit) as exc:
            scan("-o", "a.csv", "-o", alias)
    assert exc.value.code == 2
    analyze.assert_not_called()
    assert target.read_text(encoding="utf-8") == "keep"


def test_both_exports_stop_at_same_completed_ip(scan, tmp_path):
    with patch("logsentry.main.check_ip_virustotal", side_effect=[{}, KeyboardInterrupt()]):
        with pytest.raises(SystemExit) as exc:
            scan("--vt-premium", "--local-first", "--evidence-all", "-o", "a.json", "-o", "b.csv")
    assert exc.value.code == 130
    report = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))
    assert report["analysis"]["interrupted"] is True
    assert report["analysis"]["evidence_mode"] == "all"
    assert report["results"][0]["virustotal"]["status"] == "error"
    assert [r["ip"] for r in report["results"]] == ["8.8.8.8", "2001:db8::1"]
    assert [r["ip"] for r in rows(tmp_path / "b.csv")] == ["8.8.8.8", "2001:db8::1"]


def test_failed_json_write_still_attempts_csv(scan, tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        scan("-o", "missing/a.json", "-o", "b.csv")
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "Cannot write JSON file 'missing/a.json'" in captured.err
    assert "Results exported to missing/a.json" not in captured.out
    assert len(rows(tmp_path / "b.csv")) == 3
