from datetime import datetime

from logsentry.parser import IPSummary, WindowSummary
from logsentry.terminal import render_ip_context
import re
from types import SimpleNamespace

import pytest

from logsentry.terminal import detect_terminal
import io
import threading

from logsentry.terminal import StatusSpinner

def test_render_ip_context_separates_global_and_window_data():
    summary = IPSummary(
        ip="8.8.8.8",
        total_attempts=4,
        users={"root": 3, "admin": 1},
        first_seen=datetime(2026, 7, 20, 8, 0),
        last_seen=datetime(2026, 7, 20, 8, 10),
        window=WindowSummary(
            start=datetime(2026, 7, 20, 8, 0),
            end=datetime(2026, 7, 20, 8, 0, 10),
            attempts=3,
            users={"root": 2, "admin": 1},
        ),
    )

    output = render_ip_context(summary, width=72, use_unicode=False)

    assert "[IP] 8.8.8.8" in output
    assert "Global attempts" in output
    assert "root (3)" in output
    assert "admin (1)" in output
    assert "2026-07-20 08:10:00" in output
    assert "Window attempts" in output
    assert "root (2)" in output
    assert "2026-07-20 08:00:10" in output
    assert output.index("Global attempts") < output.index("Window attempts")

    lines = output.splitlines()
    assert lines[0].startswith("+")
    assert lines[-1].startswith("+")
    assert all(len(line) == 72 for line in lines)
    assert "VirusTotal" not in output
    assert "\x1b" not in output


def test_render_ip_context_wraps_long_usernames_without_terminal_controls():
    username = "very_long_username_" * 6 + "\x1b[31m"
    summary = IPSummary(
        ip="8.8.8.8",
        total_attempts=1,
        users={username: 1},
        first_seen=None,
        last_seen=None,
    )

    output = render_ip_context(summary, width=60, use_unicode=False)

    assert all(len(line) == 60 for line in output.splitlines())
    assert "\x1b" not in output

    # Remove borders, padding and wrapping to check nothing was truncated.
    content = "".join(
        line[2:-2].replace(" ", "")
        for line in output.splitlines()[1:-1]
    )
    assert username.replace("\x1b", "\\u001b") in content
    assert "Window attempts" not in output

@pytest.mark.parametrize(
    "is_tty, encoding, term, no_color, expected_color, expected_unicode",
    [
        (True, "utf-8", "xterm-256color", False, True, True),
        (False, "utf-8", "xterm-256color", False, False, False),
        (True, "ascii", "xterm", False, True, False),
        (True, "utf-8", "dumb", False, False, False),
        (True, "utf-8", "xterm", True, False, True),
    ],
    ids=["terminal", "redirected", "ascii", "dumb", "no-color"],
)
def test_detect_terminal_respects_output_capabilities(
    monkeypatch,
    is_tty,
    encoding,
    term,
    no_color,
    expected_color,
    expected_unicode,
):
    monkeypatch.setenv("TERM", term)
    monkeypatch.delenv("NO_COLOR", raising=False)
    if no_color:
        monkeypatch.setenv("NO_COLOR", "")

    stream = SimpleNamespace(
        isatty=lambda: is_tty,
        encoding=encoding,
    )

    capabilities = detect_terminal(stream)

    assert capabilities.use_color is expected_color
    assert capabilities.use_unicode is expected_unicode


def test_render_ip_context_colors_ip_without_changing_box_layout():
    summary = IPSummary(
        ip="8.8.8.8",
        total_attempts=1,
        users={"root": 1},
        first_seen=None,
        last_seen=None,
    )

    plain = render_ip_context(
        summary, width=60, use_unicode=False,
    )
    colored = render_ip_context(
        summary, width=60, use_unicode=False, use_color=True,
    )

    assert "\x1b[33m[IP] 8.8.8.8\x1b[0m" in colored
    assert re.sub(r"\x1b\[[0-9;]*m", "", colored) == plain

def test_status_spinner_stops_when_processing_is_interrupted(monkeypatch):
    monkeypatch.setenv("TERM", "xterm")

    class TerminalStream(io.StringIO):
        def isatty(self):
            return True

    stream = TerminalStream()
    frame_ready = threading.Event()
    workers = []

    def render_frame(symbol):
        workers.append(threading.current_thread())
        frame_ready.set()
        return f"| VirusTotal  {symbol} Querying... |"

    with pytest.raises(KeyboardInterrupt):
        with StatusSpinner(stream=stream, render_frame=render_frame):
            assert frame_ready.wait(timeout=2)
            raise KeyboardInterrupt

    animation_threads = [
        worker for worker in workers
        if worker is not threading.current_thread()
    ]
    assert animation_threads
    assert all(not worker.is_alive() for worker in animation_threads)
    assert "VirusTotal" in stream.getvalue()
    assert "\r" in stream.getvalue()


def test_status_spinner_does_not_animate_redirected_output(monkeypatch):
    monkeypatch.setenv("TERM", "xterm")
    stream = io.StringIO()

    with StatusSpinner(
        stream=stream,
        render_frame=lambda symbol: f"VirusTotal {symbol} Querying...",
    ):
        pass

    assert stream.getvalue() == ""