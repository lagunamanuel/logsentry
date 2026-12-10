import csv
from datetime import datetime, timedelta, timezone

import pytest

from logsentry import reporter
from logsentry.parser import (
    AttemptEvidence,
    EvidenceSummary,
    IPSummary,
    LogEvent,
    SourceLine,
    WindowSummary,
)


SUMMARY_FIELDS = [
    "ip", "malicious_engines", "total_attempts", "users",
    "first_seen", "last_seen", "window_start", "window_end",
    "window_attempts", "window_users",
]
DETAIL_FIELDS = SUMMARY_FIELDS + [
    "evidence_log", "evidence_scope", "evidence_total_attempts",
    "evidence_shown_attempts", "attempt_number", "attempt_username",
    "attempt_timestamp", "source_line_numbers", "source_text",
]


def _summary(*, window=False, evidence=True):
    """Keep global counts, scope counts and source-line counts distinct."""
    attempts = (
        AttemptEvidence(
            LogEvent("8.8.8.8", "failed", "admin", datetime(2026, 7, 20, 8, 0, 2)),
            (
                SourceLine(2, "Invalid user admin from 8.8.8.8"),
                SourceLine(4, "Failed password for invalid user admin from 8.8.8.8"),
            ),
        ),
        AttemptEvidence(
            LogEvent(
                "8.8.8.8", "failed", "root",
                datetime(2026, 7, 20, 8, 0, 3) if window else None,
            ),
            (SourceLine(20, "Failed password for root from 8.8.8.8"),),
        ),
    )
    return IPSummary(
        ip="8.8.8.8",
        total_attempts=8,
        users={"root": 7, "admin": 1},
        first_seen=datetime(2026, 7, 20, 8, 0, 2),
        last_seen=datetime(2026, 7, 20, 8, 10),
        window=WindowSummary(
            datetime(2026, 7, 20, 8, 0, 2),
            datetime(2026, 7, 20, 8, 0, 7),
            3,
            {"root": 2, "admin": 1},
        ) if window else None,
        evidence=EvidenceSummary(
            "/nonexistent/auth.log", 3 if window else 8, attempts,
        ) if evidence else None,
    )


def _read_csv(path, expected_fields):
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        assert reader.fieldnames == expected_fields
        rows = list(reader)
    assert all(None not in row and None not in row.values() for row in rows)
    return rows


def test_result_rows_without_evidence_preserves_the_summary_and_result(tmp_path):
    """The new path must not alter existing ten-column exports or its input."""
    summary = _summary(evidence=False)
    result = {"ip": "8.8.8.8", "malicious_engines": "N/A"}

    rows = reporter.result_rows(summary, result)

    assert rows == [{
        "ip": "8.8.8.8",
        "malicious_engines": "N/A",
        "total_attempts": 8,
        "users": '{"admin": 1, "root": 7}',
        "first_seen": "2026-07-20T08:00:02",
        "last_seen": "2026-07-20T08:10:00",
        "window_start": "",
        "window_end": "",
        "window_attempts": "",
        "window_users": "",
    }]
    assert result == {"ip": "8.8.8.8", "malicious_engines": "N/A"}
    destination = tmp_path / "summary.csv"
    reporter.export_to_csv(rows, str(destination))
    expected = (
        "ip,malicious_engines,total_attempts,users,first_seen,last_seen,"
        "window_start,window_end,window_attempts,window_users\r\n"
        '8.8.8.8,N/A,8,"{""admin"": 1, ""root"": 7}",'
        "2026-07-20T08:00:02,2026-07-20T08:10:00,,,,\r\n"
    )
    assert destination.read_bytes() == expected.encode("utf-8")


@pytest.mark.parametrize(
    "window, scope, total", [(False, "whole_file", 8), (True, "selected_window", 3)],
)
def test_evidence_rows_keep_scope_context_and_correlated_sources(
    tmp_path, window, scope, total,
):
    """Never split a source pair into two attempts or use the global denominator."""
    summary = _summary(window=window)
    result = {"ip": "8.8.8.8", "malicious_engines": 0}

    rows = reporter.result_rows(summary, result)
    destination = tmp_path / "evidence.csv"
    reporter.export_to_csv(rows, str(destination))
    exported = _read_csv(destination, DETAIL_FIELDS)

    assert len(rows) == len(exported) == 2
    for row in exported:
        assert row["ip"] == "8.8.8.8"
        assert row["malicious_engines"] == "0"
        assert row["total_attempts"] == "8"
        assert row["users"] == '{"admin": 1, "root": 7}'
        assert row["evidence_log"] == "/nonexistent/auth.log"
        assert row["evidence_scope"] == scope
        assert row["evidence_total_attempts"] == str(total)
        assert row["evidence_shown_attempts"] == "2"
        assert row["window_attempts"] == ("3" if window else "")
    assert [row["attempt_number"] for row in exported] == ["1", "2"]
    assert [row["attempt_username"] for row in exported] == ["admin", "root"]
    assert exported[0]["attempt_timestamp"] == "2026-07-20T08:00:02"
    assert exported[1]["attempt_timestamp"] == ("2026-07-20T08:00:03" if window else "")
    assert exported[0]["source_line_numbers"] == "2;4"
    assert exported[0]["source_text"] == (
        "Invalid user admin from 8.8.8.8\n"
        "Failed password for invalid user admin from 8.8.8.8"
    )
    assert exported[1]["source_line_numbers"] == "20"
    assert exported[1]["source_text"] == "Failed password for root from 8.8.8.8"
    assert result == {"ip": "8.8.8.8", "malicious_engines": 0}


def test_export_preserves_original_unwrapped_source_data_and_offset(tmp_path):
    """CSV stores original text, not terminal escaping, wrapping or color decoration."""
    username = 'usuário,"root"\t'
    source = 'record "quoted", café\t' + "LONG_" * 80 + "\\literal"
    timestamp = datetime(2026, 7, 20, 8, 0, tzinfo=timezone(timedelta(hours=2)))
    summary = IPSummary(
        ip="8.8.8.8",
        total_attempts=1,
        users={username: 1},
        first_seen=timestamp,
        last_seen=timestamp,
        evidence=EvidenceSummary(
            'folder,"local"/áuth.log',
            1,
            (AttemptEvidence(
                LogEvent("8.8.8.8", "failed", username, timestamp),
                (SourceLine(12345, source),),
            ),),
        ),
    )

    rows = reporter.result_rows(summary, {"ip": "8.8.8.8", "malicious_engines": "N/A"})
    destination = tmp_path / "original.csv"
    reporter.export_to_csv(rows, str(destination))
    exported = _read_csv(destination, DETAIL_FIELDS)

    assert len(exported) == 1
    assert exported[0]["attempt_username"] == username
    assert exported[0]["source_text"] == source
    assert exported[0]["source_line_numbers"] == "12345"
    assert exported[0]["evidence_log"] == 'folder,"local"/áuth.log'
    assert exported[0]["attempt_timestamp"] == "2026-07-20T08:00:00+02:00"
    assert exported[0]["evidence_total_attempts"] == "1"
    assert exported[0]["evidence_shown_attempts"] == "1"
    assert "\x1b" not in destination.read_text(encoding="utf-8")


def test_numbering_restarts_per_ip_and_context_does_not_bleed(tmp_path):
    """Independent IPs keep their own attempt numbering and reputation results."""
    first = _summary()
    second = IPSummary(
        ip="1.1.1.1", total_attempts=1, users={"guest": 1},
        first_seen=None, last_seen=None,
        evidence=EvidenceSummary(
            "/nonexistent/auth.log", 1,
            (AttemptEvidence(
                LogEvent("1.1.1.1", "failed", "guest", None),
                (SourceLine(30, "Failed password for guest from 1.1.1.1"),),
            ),),
        ),
    )

    rows = reporter.result_rows(first, {"ip": "8.8.8.8", "malicious_engines": 3})
    rows.extend(reporter.result_rows(second, {"ip": "1.1.1.1", "malicious_engines": "N/A"}))
    destination = tmp_path / "multiple.csv"
    reporter.export_to_csv(rows, str(destination))
    exported = _read_csv(destination, DETAIL_FIELDS)

    assert [(row["ip"], row["attempt_number"], row["malicious_engines"]) for row in exported] == [
        ("8.8.8.8", "1", "3"), ("8.8.8.8", "2", "3"), ("1.1.1.1", "1", "N/A"),
    ]
    assert exported[2]["total_attempts"] == "1"
    assert exported[2]["users"] == '{"guest": 1}'
    assert exported[2]["source_line_numbers"] == "30"
    assert exported[2]["attempt_timestamp"] == ""
