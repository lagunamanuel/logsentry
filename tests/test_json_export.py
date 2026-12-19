import json

import pytest

from logsentry import reporter
from logsentry.parser import analyze_log


def test_json_export_preserves_original_evidence_in_utf8(tmp_path):
    log = tmp_path / "auth.log"
    line = 'Failed password for álix from 2001:db8::1 port 42 ssh2 "a\\b"\t\x1b[31m'
    log.write_text(line + "\n", encoding="utf-8")
    summary, = analyze_log(str(log), threshold=1, evidence_limit=5)
    item = reporter.json_result(
        summary, {"ip": summary.ip, "malicious_engines": "N/A"},
        vt_enabled=False, query_vt=False,
    )
    report = reporter.json_report(
        [item], threshold=1, window_seconds=None, ip_filter=None,
        assumed_year=None, vt_enabled=False, evidence_limit=5, interrupted=True,
    )
    output = tmp_path / "informe.json"
    reporter.export_to_json(report, str(output))

    text = output.read_text(encoding="utf-8")
    assert "álix" in text
    assert "\x1b" not in text
    saved = json.loads(text)
    assert saved == report
    assert saved["results"][0]["evidence"]["attempts"][0]["sources"] == [
        {"line_number": 1, "text": line},
    ]


def test_json_export_replaces_previous_contents(tmp_path):
    output = tmp_path / "results.json"
    output.write_text("obsolete" * 100, encoding="utf-8")
    report = {"schema_version": 1, "analysis": {"interrupted": False}, "results": []}
    reporter.export_to_json(report, str(output))
    assert json.loads(output.read_text(encoding="utf-8")) == report


def test_json_export_propagates_write_errors(tmp_path):
    output = tmp_path / "missing" / "results.json"
    with pytest.raises(OSError):
        reporter.export_to_json({"results": []}, str(output))
