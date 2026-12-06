from datetime import datetime
from unittest.mock import patch

import pytest

from logsentry import parser as log_parser
from logsentry.reporter import context_fields


@pytest.fixture
def evidence_log(tmp_path):
    """Eight final attempts for 8.8.8.8, including a pair and an undated one."""
    lines = [
        "unrecognized record",
        "2026-07-20T08:00:00 srv sshd[10]: "
        "Invalid user admin from 8.8.8.8 port 45010",
        "2026-07-20T08:00:01 srv sshd[20]: "
        "Failed password for root from 1.1.1.1 port 45020 ssh2",
        "2026-07-20T08:00:02 srv sshd[10]: "
        "Failed password for invalid user admin from 8.8.8.8 port 45010 ssh2",
        "2026-07-20T08:00:03 srv sshd[11]: "
        "Failed password for root from 8.8.8.8 port 45011 ssh2",
        "2026-07-20T08:00:04 srv sshd[12]: "
        "Failed password for root from 8.8.8.8 port 45012 ssh2",
        "2026-07-20T08:00:05 srv sshd[13]: "
        "Failed password for root from 8.8.8.8 port 45013 ssh2",
        "2026-07-20T08:00:06 srv sshd[14]: "
        "Failed password for root from 8.8.8.8 port 45014 ssh2",
        "2026-07-20T08:00:07 srv sshd[15]: "
        "Failed password for root from 8.8.8.8 port 45015 ssh2",
        "2026-07-20T08:00:08 srv sshd[16]: "
        "Failed password for root from 8.8.8.8 port 45016 ssh2",
        "2026-07-20T08:00:09 srv sshd[21]: "
        "Failed password for guest from 1.1.1.1 port 45021 ssh2",
        "sshd[17]: Failed password for root from 8.8.8.8 port 45017 ssh2",
        "2026-07-20T08:00:10 srv sshd[18]: "
        "Accepted password for root from 8.8.8.8 port 45018 ssh2",
    ]
    path = tmp_path / "auth.log"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path, lines


def _context(summary):
    """Exclude evidence to check that optional detail cannot alter analysis."""
    return (
        summary.ip,
        summary.total_attempts,
        summary.users,
        summary.first_seen,
        summary.last_seen,
        summary.timestamps_mixed,
        summary.window,
    )


def _counted_lines(evidence):
    """A pair's last source is the line of its counted password-failure event."""
    return [attempt.sources[-1].line_number for attempt in evidence.attempts]


@pytest.mark.parametrize("limit", ["default", 0])
def test_disabled_evidence_never_captures_source_text(
    evidence_log, monkeypatch, limit,
):
    """Default analysis must not allocate source-text records."""
    path, _ = evidence_log

    def unexpected_source(*args, **kwargs):
        raise AssertionError("Source text captured without an evidence request")

    monkeypatch.setattr(log_parser, "SourceLine", unexpected_source)
    options = {} if limit == "default" else {"evidence_limit": limit}

    summaries = log_parser.analyze_log(str(path), threshold=2, **options)

    assert [(s.ip, s.total_attempts) for s in summaries] == [
        ("8.8.8.8", 8), ("1.1.1.1", 2),
    ]
    assert [s.evidence for s in summaries] == [None, None]


@pytest.mark.parametrize(
    "limit, expected_lines",
    [
        (1, [4]),
        (5, [4, 5, 6, 7, 8]),
        (20, [4, 5, 6, 7, 8, 9, 10, 12]),
        (None, [4, 5, 6, 7, 8, 9, 10, 12]),
    ],
)
def test_global_evidence_limits_count_attempts_not_source_lines(
    evidence_log, limit, expected_lines,
):
    """A correlated pair occupies one sample slot and retains both sources."""
    path, lines = evidence_log

    summaries = log_parser.analyze_log(
        str(path), threshold=2, evidence_limit=limit,
    )

    assert [s.ip for s in summaries] == ["8.8.8.8", "1.1.1.1"]
    evidence = summaries[0].evidence
    assert evidence.log_path == str(path)
    assert evidence.total_attempts == 8
    assert _counted_lines(evidence) == expected_lines
    first = evidence.attempts[0]
    assert first.event.username == "admin"
    assert first.event.timestamp == datetime(2026, 7, 20, 8, 0, 2)
    assert [(s.line_number, s.text) for s in first.sources] == [
        (2, lines[1]), (4, lines[3]),
    ]
    second_evidence = summaries[1].evidence
    assert second_evidence.total_attempts == 2
    assert _counted_lines(second_evidence) == ([3] if limit == 1 else [3, 11])


@pytest.mark.parametrize(
    "limit, expected_lines",
    [(5, [4, 5, 6, 7, 8]), (None, [4, 5, 6, 7, 8, 9])],
)
def test_window_evidence_uses_only_the_selected_inclusive_interval(
    evidence_log, limit, expected_lines,
):
    """Keep global totals but explain only the window that caused selection."""
    path, lines = evidence_log

    summaries = log_parser.analyze_log(
        str(path), threshold=5, window_seconds=5, evidence_limit=limit,
    )

    assert len(summaries) == 1
    summary = summaries[0]
    assert summary.total_attempts == 8
    assert summary.window.attempts == 6
    assert summary.window.start == datetime(2026, 7, 20, 8, 0, 2)
    assert summary.window.end == datetime(2026, 7, 20, 8, 0, 7)
    evidence = summary.evidence
    assert evidence.total_attempts == 6
    assert _counted_lines(evidence) == expected_lines
    # The counted event is inside the window; its paired source may precede it.
    assert [(s.line_number, s.text) for s in evidence.attempts[0].sources] == [
        (2, lines[1]), (4, lines[3]),
    ]
    assert all(a.event.timestamp is not None for a in evidence.attempts)


@pytest.mark.parametrize("limit", [5, None])
@pytest.mark.parametrize("window_seconds", [None, 5])
def test_evidence_does_not_change_detection_or_window_context(
    evidence_log, limit, window_seconds,
):
    """Collecting evidence must be observational, never an analysis modifier."""
    path, _ = evidence_log
    baseline = log_parser.analyze_log(
        str(path), threshold=2, window_seconds=window_seconds,
    )

    detailed = log_parser.analyze_log(
        str(path), threshold=2,
        window_seconds=window_seconds, evidence_limit=limit,
    )

    assert [_context(s) for s in detailed] == [_context(s) for s in baseline]
    assert all(s.evidence is not None for s in detailed)


def test_existing_csv_context_never_serializes_evidence(evidence_log):
    """Adding summary metadata must not change the existing CSV contract."""
    path, _ = evidence_log
    summary = log_parser.analyze_log(
        str(path), threshold=5, evidence_limit=5,
    )[0]

    fields = context_fields(summary)

    assert summary.evidence.total_attempts == 8
    assert fields == {
        "total_attempts": 8,
        "users": '{"admin": 1, "root": 7}',
        "first_seen": "2026-07-20T08:00:02",
        "last_seen": "2026-07-20T08:00:08",
        "window_start": "",
        "window_end": "",
        "window_attempts": "",
        "window_users": "",
    }


def test_evidence_is_captured_in_the_same_file_read(evidence_log):
    """Do not reread a potentially changed log to retrieve source lines."""
    path, lines = evidence_log

    with patch("builtins.open", wraps=open) as read_log:
        summary = log_parser.analyze_log(
            str(path), threshold=5, evidence_limit=5,
        )[0]

    read_log.assert_called_once_with(str(path), "r", encoding="utf-8")
    assert summary.evidence.attempts[0].sources[0].text == lines[1]
    assert _counted_lines(summary.evidence) == [4, 5, 6, 7, 8]


def test_ip_filter_restricts_returned_evidence(evidence_log):
    """Filtered scans must not attach another IP's evidence."""
    path, _ = evidence_log

    summaries = log_parser.analyze_log(
        str(path), threshold=2, ip_filter={"1.1.1.1"}, evidence_limit=None,
    )

    assert len(summaries) == 1
    assert summaries[0].ip == "1.1.1.1"
    assert summaries[0].evidence.total_attempts == 2
    assert _counted_lines(summaries[0].evidence) == [3, 11]
    assert all(a.event.ip == "1.1.1.1" for a in summaries[0].evidence.attempts)


@pytest.mark.parametrize(
    "options",
    [{"ip_filter": set()}, {"ip_filter": {"9.9.9.9"}}, {"threshold": 9}],
)
def test_evidence_does_not_bypass_filters_or_detection(evidence_log, options):
    """Evidence requests do not create results for unselected IPs."""
    path, _ = evidence_log

    assert log_parser.analyze_log(
        str(path), evidence_limit=None, **options,
    ) == []


@pytest.mark.parametrize("limit", [-1, -5])
def test_negative_evidence_limit_is_rejected_before_opening_file(tmp_path, limit):
    """Reject invalid sampling limits rather than silently slicing backwards."""
    with pytest.raises(ValueError, match="evidence_limit"):
        log_parser.analyze_log(
            str(tmp_path / "missing.log"), evidence_limit=limit,
        )


def test_window_evidence_sample_preserves_file_order_not_timestamp_order(tmp_path):
    """Finding the densest window must not reorder the displayed sample."""
    path = tmp_path / "out-of-order.log"
    lines = [
        "2026-07-20T08:00:10 srv sshd[1]: "
        "Failed password for root from 8.8.8.8 port 45001 ssh2",
        "2026-07-20T08:00:00 srv sshd[2]: "
        "Failed password for admin from 8.8.8.8 port 45002 ssh2",
        "2026-07-20T08:00:05 srv sshd[3]: "
        "Failed password for guest from 8.8.8.8 port 45003 ssh2",
        "2026-07-20T08:01:10 srv sshd[4]: "
        "Failed password for backup from 8.8.8.8 port 45004 ssh2",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    summary = log_parser.analyze_log(
        str(path), threshold=3, window_seconds=15, evidence_limit=2,
    )[0]

    assert summary.total_attempts == 4
    assert summary.window.start == datetime(2026, 7, 20, 8, 0, 0)
    assert summary.window.end == datetime(2026, 7, 20, 8, 0, 10)
    assert summary.evidence.total_attempts == 3
    assert _counted_lines(summary.evidence) == [1, 2]
    assert [a.event.username for a in summary.evidence.attempts] == ["root", "admin"]
