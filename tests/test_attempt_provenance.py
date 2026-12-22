from datetime import datetime

import pytest

from logsentry import parser as log_parser


def _final_entries(lines, *, capture_sources=True, window_mode=False):
    """Apply replacement identifiers without recreating correlation rules."""
    entries = {}
    for entry in log_parser._iter_failed_entries(
        iter(lines),
        window_mode=window_mode,
        capture_sources=capture_sources,
    ):
        if entry.replaced_line_number is not None:
            del entries[entry.replaced_line_number]
        entries[entry.line_number] = entry
    return list(entries.values())


def _sources(entry):
    return [(source.line_number, source.text) for source in entry.sources]


@pytest.mark.parametrize("process", ["sshd", "sshd-session"])
@pytest.mark.parametrize("window, ip", [(None, "192.0.2.42"), (60, "2001:db8::7")])
def test_invalid_user_pairs_count_once_at_default_threshold(tmp_path, process, window, ip):
    """Three pairs must stay below five; five must retain all ten source lines."""
    path = tmp_path / "auth.log"
    lines = []
    for i in range(5):
        source = f"admin from {ip} port {50100 + i}"
        prefix = f"lab {process}[{100 + i}]:"
        lines.extend([
            f"Dec 22 10:00:0{2*i} {prefix} Invalid user {source}",
            f"Dec 22 10:00:0{2*i+1} {prefix} Failed password for invalid user {source} ssh2",
        ])

    path.write_text("\n".join(lines[:6]), encoding="utf-8")
    assert log_parser.analyze_log(path, window_seconds=window) == []

    path.write_text("\n".join(lines), encoding="utf-8")
    summary, = log_parser.analyze_log(path, window_seconds=window, evidence_limit=None)
    assert summary.total_attempts == 5
    if window is not None:
        assert summary.window.attempts == 5
    assert [_sources(a) for a in summary.evidence.attempts] == [
        [(i + 1, lines[i]), (i + 2, lines[i + 1])] for i in range(0, 10, 2)
    ]


def test_unknown_process_does_not_correlate():
    entries = _final_entries([
        "Dec 22 10:00:00 lab sshd-other[1]: Invalid user admin from 192.0.2.42\n",
        "Dec 22 10:00:01 lab sshd-other[1]: Failed password for invalid user admin from 192.0.2.42\n",
    ])
    assert len(entries) == 2


def test_source_numbers_include_blank_and_unrecognized_lines():
    """References must point to physical log lines, not parsed-event ordinals."""
    text = (
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed password for root from 8.8.8.8 port 45001 ssh2  "
    )

    entries = _final_entries(["\n", "unrecognized record\n", text + "\r\n"])

    assert len(entries) == 1
    entry = entries[0]
    assert entry.line_number == 3
    assert entry.replaced_line_number is None
    assert entry.event.ip == "8.8.8.8"
    assert entry.event.username == "root"
    assert _sources(entry) == [(3, text)]


def test_correlated_attempt_preserves_both_original_lines():
    """Replacing the invalid-user candidate must not discard its source text."""
    invalid = (
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Invalid user admin from 1.1.1.1 port 45001"
    )
    unrelated = (
        "2026-07-20T08:00:01 srv sshd[2]: "
        "Failed password for root from 8.8.8.8 port 45002 ssh2"
    )
    failed = (
        "2026-07-20T08:00:02 srv sshd[1]: "
        "Failed password for invalid user admin from 1.1.1.1 port 45001 ssh2"
    )

    entries = _final_entries(["ignored\n", invalid + "\n", unrelated + "\n", failed])

    assert [(e.line_number, e.event.ip) for e in entries] == [
        (3, "8.8.8.8"),
        (4, "1.1.1.1"),
    ]
    assert _sources(entries[0]) == [(3, unrelated)]
    correlated = entries[1]
    assert correlated.replaced_line_number == 2
    assert correlated.event.timestamp == datetime(2026, 7, 20, 8, 0, 2)
    assert _sources(correlated) == [(2, invalid), (4, failed)]


@pytest.mark.parametrize(
    "following",
    [
        "2026-07-20T08:00:06 srv sshd[1]: "
        "Failed password for invalid user admin from 1.1.1.1 port 45001 ssh2",
        "2026-07-20T08:00:01 srv sshd[1]: "
        "Failed password for invalid user admin from 1.1.1.1 port 45002 ssh2",
        "2026-07-20T08:00:01 other sshd[1]: "
        "Failed password for invalid user admin from 1.1.1.1 port 45001 ssh2",
        "2026-07-20T08:00:01 srv sshd[2]: "
        "Failed password for invalid user admin from 1.1.1.1 port 45001 ssh2",
        "2026-07-20T08:00:01 srv sshd[1]: "
        "Failed password for invalid user guest from 1.1.1.1 port 45001 ssh2",
        "2026-07-20T08:00:01 srv sshd[1]: "
        "Failed password for invalid user admin from 8.8.8.8 port 45001 ssh2",
    ],
    ids=["expired", "different-port", "different-host", "different-pid",
         "different-user", "different-ip"],
)
@pytest.mark.parametrize("process", ["sshd", "sshd-session"])
def test_uncorrelated_attempts_keep_separate_sources(following, process):
    """Provenance must not invent a pair when a correlation condition fails."""
    invalid = (
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Invalid user admin from 1.1.1.1 port 45001"
    )

    invalid = invalid.replace("sshd[", f"{process}[")
    following = following.replace("sshd[", f"{process}[")
    entries = _final_entries([invalid + "\n", following + "\n"])

    assert len(entries) == 2
    assert [e.replaced_line_number for e in entries] == [None, None]
    assert [_sources(e) for e in entries] == [[(1, invalid)], [(2, following)]]


@pytest.mark.parametrize(
    "intervening",
    [
        "2026-07-20T08:00:01 srv sshd[1]: "
        "Connection closed by 1.1.1.1 [preauth]",
        "2026-07-20T08:00:01 srv sshd[1]: "
        "Accepted password for admin from 1.1.1.1 port 45001 ssh2",
    ],
    ids=["connection-ended", "intervening-authentication"],
)
@pytest.mark.parametrize("process", ["sshd", "sshd-session"])
def test_consumed_candidate_does_not_leak_into_later_evidence(intervening, process):
    """An old candidate's source must not attach to a later independent failure."""
    invalid = (
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Invalid user admin from 1.1.1.1 port 45001"
    )
    failed = (
        "2026-07-20T08:00:02 srv sshd[1]: "
        "Failed password for invalid user admin from 1.1.1.1 port 45001 ssh2"
    )

    invalid, intervening, failed = (
        line.replace("sshd[", f"{process}[")
        for line in (invalid, intervening, failed)
    )
    entries = _final_entries([invalid + "\n", intervening + "\n", failed + "\n"])

    assert len(entries) == 2
    assert [_sources(e) for e in entries] == [[(1, invalid)], [(3, failed)]]
    assert [e.replaced_line_number for e in entries] == [None, None]


def test_repeated_candidate_preserves_only_the_matching_pair():
    """A newer invalid-user candidate replaces pending state, not earlier counts."""
    first = (
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Invalid user admin from 1.1.1.1 port 45001"
    )
    second = (
        "2026-07-20T08:00:01 srv sshd[1]: "
        "Invalid user admin from 1.1.1.1 port 45001"
    )
    failed = (
        "2026-07-20T08:00:02 srv sshd[1]: "
        "Failed password for invalid user admin from 1.1.1.1 port 45001 ssh2"
    )

    entries = _final_entries([first + "\n", second + "\n", failed + "\n"])

    assert [e.line_number for e in entries] == [1, 3]
    assert [_sources(e) for e in entries] == [
        [(1, first)],
        [(2, second), (3, failed)],
    ]


def test_unmatched_candidate_at_eof_keeps_its_source():
    """EOF does not discard an invalid-user attempt without a password line."""
    text = (
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Invalid user admin from 1.1.1.1 port 45001"
    )

    entries = _final_entries([text])

    assert len(entries) == 1
    assert entries[0].replaced_line_number is None
    assert _sources(entries[0]) == [(1, text)]


def test_undated_attempts_keep_sources_without_becoming_a_pair():
    """Missing timestamps must not prevent references or invent correlation."""
    invalid = "sshd[1]: Invalid user admin from 1.1.1.1 port 45001"
    failed = (
        "sshd[1]: Failed password for invalid user admin "
        "from 1.1.1.1 port 45001 ssh2"
    )

    entries = _final_entries([invalid + "\n", failed + "\n"])

    assert len(entries) == 2
    assert [e.event.timestamp for e in entries] == [None, None]
    assert [_sources(e) for e in entries] == [[(1, invalid)], [(2, failed)]]


def test_same_timestamp_does_not_merge_independent_attempts():
    """Evidence identity must use source lines, not timestamps."""
    first = (
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed password for root from 8.8.8.8 port 45001 ssh2"
    )
    second = (
        "2026-07-20T08:00:00 srv sshd[2]: "
        "Failed password for root from 8.8.8.8 port 45002 ssh2"
    )

    entries = _final_entries([first + "\n", second + "\n"])

    assert [e.line_number for e in entries] == [1, 2]
    assert [_sources(e) for e in entries] == [[(1, first)], [(2, second)]]


@pytest.mark.parametrize("capture", [None, False], ids=["default", "explicit"])
def test_disabled_capture_keeps_correlation_without_source_objects(
    monkeypatch, capture,
):
    """Normal analysis must not construct source-text objects, even for pairs."""
    def unexpected_source(*args, **kwargs):
        raise AssertionError("Source text was retained with capture disabled")

    monkeypatch.setattr(log_parser, "SourceLine", unexpected_source, raising=False)
    lines = [
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Invalid user admin from 1.1.1.1 port 45001\n",
        "2026-07-20T08:00:02 srv sshd[1]: "
        "Failed password for invalid user admin from 1.1.1.1 port 45001 ssh2\n",
    ]
    options = {} if capture is None else {"capture_sources": capture}

    entries = list(log_parser._iter_failed_entries(
        iter(lines), window_mode=False, **options,
    ))

    assert len(entries) == 2
    assert [e.line_number for e in entries] == [1, 2]
    assert [e.replaced_line_number for e in entries] == [None, 1]
    assert [e.sources for e in entries] == [(), ()]


def test_window_mode_keeps_its_existing_event_eligibility():
    """Adding provenance must not make non-password failures count globally."""
    text = (
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed publickey for root from 8.8.8.8 port 45001 ssh2"
    )

    assert _final_entries([text + "\n"], window_mode=False) == []
    entries = _final_entries([text + "\n"], window_mode=True)
    assert len(entries) == 1
    assert _sources(entries[0]) == [(1, text)]
