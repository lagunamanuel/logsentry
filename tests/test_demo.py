import csv
import json

import pytest

from logsentry.main import main


@pytest.fixture
def demo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VT_API_KEY", "unused")
    monkeypatch.setattr("logsentry.main.check_ip_virustotal",
                        lambda *a, **kw: pytest.fail("Unexpected VirusTotal lookup"))

    def run(*options):
        monkeypatch.setattr("sys.argv", ["logsentry", "--demo", *options])
        main()

    return run


def test_demo_ignores_working_directory(demo, tmp_path, capsys):
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples/auth.log").write_text("", encoding="utf-8")
    demo("--local-first", "-o", "report.json")
    assert "Demo (synthetic SSH log)" in capsys.readouterr().out
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert report["analysis"]["virustotal_enabled"] is False
    assert [(r["ip"], r["total_attempts"]) for r in report["results"]] == [
        ("192.0.2.42", 7), ("2001:db8::7", 5),
    ]


@pytest.mark.parametrize("flag,count", [("-e", 5), ("--evidence-all", 7)])
def test_demo_window_and_exports(demo, tmp_path, flag, count):
    demo("-w", "60", flag, "-o", "a.csv", "-o", "a.json")
    with (tmp_path / "a.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    result, = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))["results"]
    assert result["ip"] == "192.0.2.42"
    assert len(rows) == len(result["evidence"]["attempts"]) == count


def test_demo_ipv6_filter(demo, capsys):
    demo("--ip", "2001:DB8::7", "-e")
    out = capsys.readouterr().out
    assert "2001:db8::7" in out and "192.0.2.42" not in out
    assert "Line 2" in out and "Line 3" in out


@pytest.mark.parametrize("flag", ["--vt", "--vt-premium"])
@pytest.mark.parametrize("with_key", [True, False])
def test_demo_rejects_vt_before_credentials(demo, flag, with_key, monkeypatch, capsys):
    if not with_key:
        monkeypatch.delenv("VT_API_KEY")
    with pytest.raises(SystemExit) as exc:
        demo(flag)
    assert exc.value.code == 2
    assert capsys.readouterr().err.strip() == "[ERROR] VirusTotal is not compatible with --demo"


def test_demo_excludes_log(demo, capsys):
    with pytest.raises(SystemExit) as exc:
        demo("-l", "auth.log")
    assert exc.value.code == 2
    error = capsys.readouterr().err.split("[ERROR]")[-1]
    assert "--demo" in error and "--log" in error
