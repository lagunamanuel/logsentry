import io
import threading
from types import SimpleNamespace

import pytest

from logsentry.terminal import StatusSpinner, detect_terminal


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


def test_status_spinner_stops_when_processing_is_interrupted(monkeypatch):
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setenv("LINES", "24")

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
