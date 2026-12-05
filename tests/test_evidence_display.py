import io
import re
from datetime import datetime

import pytest

from logsentry import boxes
from logsentry.display import ConsoleDisplay
from logsentry.parser import (
    AttemptEvidence,
    EvidenceSummary,
    IPSummary,
    LogEvent,
    SourceLine,
    WindowSummary,
)


def _summary(*, window=False, total=8, attempts=None, log_path="/var/log/auth.log"):
    """Provide real evidence models without relying on the parser's selection."""
    if attempts is None:
        attempts = (
            AttemptEvidence(
                event=LogEvent(
                    ip="8.8.8.8", kind="failed", username="admin",
                    timestamp=datetime(2026, 7, 20, 8, 0, 2),
                ),
                sources=(
                    SourceLine(2, "Invalid user admin from 8.8.8.8"),
                    SourceLine(4, "Failed password for invalid user admin from 8.8.8.8"),
                ),
            ),
            AttemptEvidence(
                event=LogEvent(
                    ip="8.8.8.8", kind="failed", username="root",
                    timestamp=datetime(2026, 7, 20, 8, 0, 3) if window else None,
                ),
                sources=(SourceLine(20, "Failed password for root from 8.8.8.8"),),
            ),
        )
    return IPSummary(
        ip="8.8.8.8",
        total_attempts=total,
        users={"admin": 1, "root": total - 1},
        first_seen=datetime(2026, 7, 20, 8, 0, 2),
        last_seen=datetime(2026, 7, 20, 8, 10),
        window=WindowSummary(
            start=datetime(2026, 7, 20, 8, 0, 2),
            end=datetime(2026, 7, 20, 8, 0, 7),
            attempts=3,
            users={"admin": 1, "root": 2},
        ) if window else None,
        evidence=EvidenceSummary(
            log_path=log_path,
            total_attempts=3 if window else total,
            attempts=attempts,
        ),
    )


def _plain(summary, **options):
    return boxes.render_ip_context(summary, use_unicode=False, **options)


def test_evidence_section_distinguishes_sample_scope_and_reputation():
    """A sample must not look complete or be confused with the VT verdict."""
    output = _plain(_summary(), vt_status="0 engines flagged")

    assert "[EVIDENCE] LOCAL EVIDENCE" in output
    assert "Whole file" in output
    assert "/var/log/auth.log" in output
    assert "2 of 8 attempts" in output
    assert "--evidence-all" in output
    assert output.index("Global attempts") < output.index("[EVIDENCE]")
    assert output.index("[EVIDENCE]") < output.index("VirusTotal")
    assert output.count("[EVIDENCE]") == 1


def test_correlated_evidence_shows_two_lines_but_one_attempt():
    """Do not present the source pair as two additional authentication attempts."""
    output = _plain(_summary())

    assert "Attempt 1" in output
    assert "Attempt 2" in output
    assert "Attempt 3" not in output
    assert "1 attempt (correlated entries)" in output
    assert "Line 2" in output
    assert "Line 4" in output
    assert "Line 20" in output
    assert "Invalid user admin from 8.8.8.8" in output
    assert "Failed password for invalid user admin from 8.8.8.8" in output
    assert output.index("Line 2") < output.index("Line 4") < output.index("Line 20")
    assert "root - N/A" in output


def test_window_evidence_uses_its_own_denominator_and_keeps_pair_sources():
    """The sample describes the selected window, not the global attempt count."""
    output = _plain(_summary(window=True, total=20))

    assert "Selected window" in output
    assert "2 of 3 attempts" in output
    assert "2 of 20 attempts" not in output
    assert output.index("Window end") < output.index("[EVIDENCE]")
    # The source of a correlated attempt can precede the selected interval.
    assert "Line 2" in output
    assert "Line 4" in output
    assert "Invalid user admin from 8.8.8.8" in output


def test_complete_evidence_does_not_offer_an_unnecessary_all_hint():
    """Do not tell the user there are hidden attempts when all are displayed."""
    output = _plain(_summary(total=2))

    assert "2 of 2 attempts" in output
    assert "--evidence-all" not in output


def test_single_attempt_uses_singular_count():
    """A one-attempt result should not advertise multiple attempts."""
    attempt = AttemptEvidence(
        event=LogEvent("8.8.8.8", "failed", "root", None),
        sources=(SourceLine(1, "Failed password for root from 8.8.8.8"),),
    )

    output = _plain(_summary(total=1, attempts=(attempt,)))

    assert "1 of 1 attempt" in output
    assert "1 of 1 attempts" not in output
    assert "--evidence-all" not in output


@pytest.mark.parametrize("width", [40, 60, 72])
@pytest.mark.parametrize("use_unicode", [False, True])
def test_evidence_wraps_without_truncating_long_source_text(width, use_unicode):
    """Evidence must obey the same fixed-width boxes without dropping tokens."""
    token = "LONG_SOURCE_" * 14 + "END_OF_SOURCE"
    attempt = AttemptEvidence(
        event=LogEvent("8.8.8.8", "failed", "root", None),
        sources=(SourceLine(12345, token),),
    )
    summary = _summary(
        total=1,
        attempts=(attempt,),
        log_path="/very_long_path/" + "directory/" * 12 + "auth.log",
    )

    output = boxes.render_ip_context(
        summary, width=width, use_unicode=use_unicode,
    )

    assert all(len(line) == width for line in output.splitlines())
    content = "".join(
        line[2:-2].replace(" ", "")
        for line in output.splitlines()[1:-1]
    )
    assert token in content
    assert summary.evidence.log_path in content
    assert "Line12345" in content
    assert "\x1b" not in output
    if not use_unicode:
        assert output.isascii()


def test_untrusted_evidence_fields_cannot_inject_terminal_controls():
    """Escape the filename, usernames and source text, not just IP labels."""
    payload = "\x1b[31m\r\n\t\x00\u202e"
    attempt = AttemptEvidence(
        event=LogEvent("8.8.8.8", "failed", "user" + payload, None),
        sources=(SourceLine(7, "record" + payload),),
    )

    output = _plain(_summary(
        total=1, attempts=(attempt,), log_path="auth" + payload + ".log",
    ))

    assert "\x1b" not in output
    assert "\r" not in output
    assert "\t" not in output
    assert "\x00" not in output
    assert "\u202e" not in output
    assert output.isascii()
    content = "".join(
        line[2:-2].replace(" ", "")
        for line in output.splitlines()[1:-1]
    )
    escaped = "\\u001b[31m\\r\\n\\t\\u0000\\u202e"
    assert "auth" + escaped + ".log" in content
    assert "user" + escaped in content
    assert "record" + escaped in content


def test_render_evidence_context_omits_absent_metadata():
    """The formatting helper must leave existing summaries untouched."""
    summary = IPSummary(
        ip="8.8.8.8", total_attempts=1, users={"root": 1},
        first_seen=None, last_seen=None,
    )

    assert boxes.render_evidence_context(summary, use_unicode=False) == []


def test_render_evidence_context_rejects_unsupported_box_width():
    """The standalone formatter must enforce the existing minimum width."""
    with pytest.raises(ValueError, match="40"):
        boxes.render_evidence_context(_summary(), width=39)


def test_full_local_box_and_compact_lookup_do_not_repeat_evidence(monkeypatch):
    """Local-first presentation must display source records only once."""
    monkeypatch.setenv("NO_COLOR", "1")
    stream = io.StringIO()
    display = ConsoleDisplay(stream=stream)
    summary = _summary()

    display.show_ip(summary)
    with display.lookup(summary, compact=True) as lookup:
        lookup.complete(0)

    output = stream.getvalue()
    assert output.count("[EVIDENCE] LOCAL EVIDENCE") == 1
    assert output.count("Line 20") == 1
    assert output.index("Line 20") < output.index("Querying...")
    assert "0 engines flagged" in output
    assert "\x1b" not in output
    assert "\r" not in output


def test_sequential_lookup_displays_evidence_before_query_progress(monkeypatch):
    """Adding detail must not displace the final active VT status row."""
    monkeypatch.setenv("NO_COLOR", "1")
    stream = io.StringIO()
    display = ConsoleDisplay(stream=stream)

    with display.lookup(_summary()) as lookup:
        lookup.complete(1)

    output = stream.getvalue()
    assert output.count("[EVIDENCE] LOCAL EVIDENCE") == 1
    assert output.index("Line 20") < output.index("Querying...")
    assert output.index("Querying...") < output.index("1 engine flagged")


@pytest.mark.parametrize("width", [40, 60, 72])
@pytest.mark.parametrize("use_unicode", [False, True])
def test_evidence_colors_only_structure_without_changing_visible_layout(
    width, use_unicode,
):
    """Color is applied after wrapping, never counted as visible box width."""
    summary = _summary()
    plain = boxes.render_ip_context(
        summary, width=width, use_unicode=use_unicode,
    )

    colored = boxes.render_ip_context(
        summary, width=width, use_unicode=use_unicode, use_color=True,
    )

    assert "\x1b[36m[EVIDENCE] LOCAL EVIDENCE\x1b[0m" in colored
    assert "\x1b[36mAttempt 1\x1b[0m" in colored
    assert "\x1b[36mAttempt 2\x1b[0m" in colored
    assert colored.count("\x1b[36m") == 3
    visible = re.sub(r"\x1b\[[0-9;]*m", "", colored)
    assert visible == plain
    assert all(len(line) == width for line in visible.splitlines())


def test_log_content_cannot_impersonate_highlighted_attempt_labels():
    """Words matching UI headings in log data must remain plain and escaped."""
    attempt = AttemptEvidence(
        event=LogEvent("8.8.8.8", "failed", "Attempt 1", None),
        sources=(SourceLine(
            7, "[EVIDENCE] LOCAL EVIDENCE Attempt 1 \x1b[31mFAKE",
        ),),
    )
    summary = _summary(
        total=1,
        attempts=(attempt,),
        log_path="Attempt 1 [EVIDENCE] LOCAL EVIDENCE.log",
    )

    output = boxes.render_ip_context(
        summary, width=120, use_unicode=False, use_color=True,
    )

    assert output.count("\x1b[36m") == 2
    heading = "\x1b[36m[EVIDENCE] LOCAL EVIDENCE\x1b[0m"
    label = "\x1b[36mAttempt 1\x1b[0m"
    assert heading in output
    assert label in output
    file_row = next(line for line in output.splitlines() if "| Log file" in line)
    source_row = next(line for line in output.splitlines() if "| Line 7" in line)
    attempt_row = next(line for line in output.splitlines() if label in line)
    assert "\x1b" not in file_row
    assert "\x1b" not in source_row
    assert "\\u001b[31mFAKE" in source_row
    assert "\x1b[31m" not in output
    assert attempt_row.count("\x1b[36m") == 1
    assert "Attempt 1 - N/A" in attempt_row


@pytest.mark.parametrize(
    "interactive, no_color, term, expected_color",
    [
        (True, False, "xterm", True),
        (True, True, "xterm", False),
        (False, False, "xterm", False),
        (True, False, "dumb", False),
    ],
)
def test_evidence_highlighting_respects_terminal_color_policy(
    monkeypatch, interactive, no_color, term, expected_color,
):
    """The presenter, not the formatter, decides when terminal color is allowed."""
    class OutputStream(io.StringIO):
        def isatty(self):
            return interactive

    monkeypatch.setenv("TERM", term)
    monkeypatch.delenv("NO_COLOR", raising=False)
    if no_color:
        monkeypatch.setenv("NO_COLOR", "1")
    stream = OutputStream()

    ConsoleDisplay(stream=stream).show_ip(_summary())

    output = stream.getvalue()
    assert ("\x1b[36m[EVIDENCE] LOCAL EVIDENCE\x1b[0m" in output) == expected_color
    assert ("\x1b[36mAttempt 1\x1b[0m" in output) == expected_color
    if not expected_color:
        assert "\x1b" not in output


def test_standalone_evidence_formatter_accepts_explicit_color_opt_in():
    """The full-box renderer must be able to request evidence highlighting."""
    plain = boxes.render_evidence_context(
        _summary(), use_unicode=False,
    )

    colored = boxes.render_evidence_context(
        _summary(), use_unicode=False, use_color=True,
    )

    assert "\x1b[36m[EVIDENCE] LOCAL EVIDENCE\x1b[0m" in colored[0]
    assert [re.sub(r"\x1b\[[0-9;]*m", "", row) for row in colored] == plain
