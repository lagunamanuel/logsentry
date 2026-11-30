"""
Terminal capabilities, ANSI colors and active-line animation.
"""

import os
import shutil
import threading
from dataclasses import dataclass
from typing import Callable, Optional, TextIO


@dataclass(frozen=True)
class TerminalCapabilities:
    """
    Stores presentation capabilities for an output stream.

    Attributes:
        use_color (bool): Whether ANSI colors can be emitted.
        use_unicode (bool): Whether Unicode box borders can be emitted.
    """

    use_color: bool
    use_unicode: bool


class StatusSpinner:
    """
    Animates the current status line while the main thread performs work.

    Does not animate redirected output, dumb terminals or terminals
    narrower than the supplied line width. Stops its worker before
    returning control to the caller.

    Args:
        stream (TextIO): Output stream used for animation.
        render_frame (Callable[[str], str]): Builds a fixed-width status
            line containing the supplied spinner symbol.
        width (int): Required terminal width for safe animation.

    Attributes:
        enabled (bool): Whether animation is available for this stream.
    """

    def __init__(
        self,
        *,
        stream: TextIO,
        render_frame: Callable[[str], str],
        width: int = 72,
    ) -> None:
        self.enabled = (
            stream.isatty()
            and os.environ.get("TERM") != "dumb"
            and shutil.get_terminal_size(fallback=(80, 24)).columns >= width
        )
        self._stream = stream
        self._render_frame = render_frame
        self._width = width
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def __enter__(self) -> "StatusSpinner":
        """
        Starts animation when the output stream supports it.

        Returns:
            StatusSpinner: The active context manager.
        """
        if self.enabled:
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._animate,
                name="logsentry-status",
                daemon=True,
            )
            try:
                self._thread.start()
            except BaseException:
                self._stop.set()
                if self._thread.ident is not None:
                    self._thread.join()
                raise
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        """
        Stops animation before normal output or exception handling resumes.

        Returns:
            bool: False, allowing exceptions to propagate.
        """
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        return False

    def _animate(self) -> None:
        """
        Writes spinner frames without moving into previous output lines.

        Pauses updates if the terminal becomes too narrow. Uses an event
        wait so stopping does not depend on the animation interval.
        """
        symbols = ("/", "-", "\\", "|")
        index = 0

        while not self._stop.is_set():
            columns = shutil.get_terminal_size(fallback=(80, 24)).columns
            if columns >= self._width:
                frame = self._render_frame(symbols[index % len(symbols)])
                try:
                    self._stream.write("\r" + frame)
                    self._stream.flush()
                except (OSError, ValueError, UnicodeError):
                    self._stop.set()
                    return
                index += 1

            if self._stop.wait(0.1):
                break


def detect_terminal(stream: TextIO) -> TerminalCapabilities:
    """
    Detects presentation capabilities without writing to the stream.

    Disables colors and Unicode borders for redirected output and
    terminals declaring TERM=dumb. Respects NO_COLOR independently
    of Unicode support.

    Args:
        stream (TextIO): Output stream whose capabilities are inspected.

    Returns:
        TerminalCapabilities: Supported presentation features.
    """
    interactive = stream.isatty() and os.environ.get("TERM") != "dumb"
    use_color = interactive and "NO_COLOR" not in os.environ
    use_unicode = False

    if interactive:
        encoding = getattr(stream, "encoding", None)
        if encoding:
            try:
                "┌┐└┘─│".encode(encoding)
            except (UnicodeEncodeError, LookupError):
                pass
            else:
                use_unicode = True

    return TerminalCapabilities(
        use_color=use_color,
        use_unicode=use_unicode,
    )


def colorize(text: str, color: str, *, enabled: bool = False) -> str:
    """
    Applies a named ANSI color when explicitly enabled.

    Only presentation code should supply the text. Untrusted log
    contents must be escaped before calling this function.

    Args:
        text (str): Text to decorate.
        color (str): Color name: yellow, cyan, green or red.
        enabled (bool): Whether ANSI color sequences can be emitted.

    Returns:
        str: Colored text, or unchanged text when disabled.

    Raises:
        ValueError: If the requested color is unsupported.
    """
    colors = {
        "yellow": 33,
        "cyan": 36,
        "green": 32,
        "red": 31,
    }

    if color not in colors:
        raise ValueError(f"Unsupported terminal color: {color}")

    if not enabled:
        return text

    return f"\x1b[{colors[color]}m{text}\x1b[0m"
