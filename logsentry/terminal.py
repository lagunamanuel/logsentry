"""
Terminal presentation helpers for local authentication summaries.
"""

import json
import textwrap
import shutil
import threading
from logsentry.parser import IPSummary
import os
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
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


def _safe_text(value: str) -> str:
    """
    Escapes text for safe and predictable terminal rendering.

    Represents control and non-ASCII characters as escaped sequences,
    preventing log contents from being interpreted as terminal commands.

    Args:
        value (str): Untrusted text to display.

    Returns:
        str: Escaped text without surrounding JSON quotes.
    """
    return json.dumps(value, ensure_ascii=True)[1:-1]


def _format_users(users: dict) -> str:
    """
    Formats targeted usernames and their attempt counts.

    Orders users by descending attempt count, then by username
    to resolve ties consistently. Escapes usernames before display.

    Args:
        users (dict): Mapping of usernames to counted attempts.

    Returns:
        str: Formatted username counts, or 'N/A' when empty.
    """
    ordered = sorted(users.items(), key=lambda item: (-item[1], item[0]))
    return ", ".join(
        f"{_safe_text(username)} ({count})"
        for username, count in ordered
    ) or "N/A"


def render_box_field(
    label: str,
    value: str,
    *,
    width: int = 72,
    use_unicode: bool = True,
) -> list[str]:
    """
    Formats a field as wrapped rows inside a fixed-width box.

    Values must already be escaped before formatting. Does not add colors
    or write to the terminal.

    Args:
        label (str): Field label aligned with other box fields.
        value (str): Display-safe field value.
        width (int): Total box width, including borders.
        use_unicode (bool): Use Unicode borders instead of ASCII.

    Returns:
        list[str]: Padded rows containing the label and wrapped value.
    """
    inner_width = width - 4
    vertical = "│" if use_unicode else "|"
    return [
        f"{vertical} {part.ljust(inner_width)} {vertical}"
        for part in textwrap.wrap(
            f"{label:<17}{value}",
            width=inner_width,
            subsequent_indent=" " * 17,
            break_long_words=True,
            break_on_hyphens=False,
        )
    ]


def render_ip_context(
    summary: IPSummary,
    *,
    width: int = 72,
    use_unicode: bool = True,
    use_color: bool = False,
    vt_status: Optional[str] = None,
) -> str:
    """
    Renders local authentication context inside a fixed-width box.

    Includes global attempt counts, targeted users and first/last
    timestamps. Adds window context when available. Wraps long values
    without truncating them.

    Applies optional IP highlighting after calculating the box layout.
    Optionally includes a supplied VirusTotal status.
    Does not print output or make API calls.

    Args:
        summary (IPSummary): Local authentication summary for one IP.
        width (int): Total box width, including borders.
        use_unicode (bool): Use Unicode borders instead of ASCII.
        use_color (bool): Highlight the IP using ANSI yellow.
        vt_status (Optional[str]): Status to display, or None to omit it.

    Returns:
        str: Multiline box containing the local context.

    Raises:
        ValueError: If width is less than 40 characters.
    """
    if width < 40:
        raise ValueError("Box width must be at least 40 characters")

    if use_unicode:
        top_left, top_right = "┌", "┐"
        bottom_left, bottom_right = "└", "┘"
        horizontal, vertical = "─", "│"
    else:
        top_left = top_right = bottom_left = bottom_right = "+"
        horizontal, vertical = "-", "|"

    inner_width = width - 4
    title = f"{horizontal} [IP] {_safe_text(summary.ip)} "
    title_fits = len(title) <= width - 2
    top = (
        title.ljust(width - 2, horizontal)
        if title_fits
        else horizontal * (width - 2)
    )
    lines = [f"{top_left}{top}{top_right}"]

    def add_line(text: str = "") -> None:
        lines.append(f"{vertical} {text.ljust(inner_width)} {vertical}")

    def add_wrapped(text: str, *, subsequent_indent: str = "") -> None:
        for part in textwrap.wrap(
            text,
            width=inner_width,
            subsequent_indent=subsequent_indent,
            break_long_words=True,
            break_on_hyphens=False,
        ):
            add_line(part)

    def add_field(label: str, value: str) -> None:
        lines.extend(
            render_box_field(
                label,
                value,
                width=width,
                use_unicode=use_unicode,
            )
        )

    def format_date(value) -> str:
        return value.isoformat(sep=" ") if value is not None else "N/A"

    add_line()
    if not title_fits:
        add_wrapped(f"[IP] {_safe_text(summary.ip)}")
        add_line()

    add_field("Global attempts", str(summary.total_attempts))
    add_field("Users", _format_users(summary.users))
    add_field("First seen", format_date(summary.first_seen))
    add_field("Last seen", format_date(summary.last_seen))

    if summary.window is not None:
        window = summary.window
        add_line()
        add_line("Window context")
        add_field("Window attempts", str(window.attempts))
        add_field("Window users", _format_users(window.users))
        add_field("Window start", format_date(window.start))
        add_field("Window end", format_date(window.end))

    if vt_status is not None:
        add_line()
        add_field("VirusTotal", _safe_text(vt_status))

    add_line()
    lines.append(
        f"{bottom_left}{horizontal * (width - 2)}{bottom_right}"
    )
    output = "\n".join(lines)
    ip_label = f"[IP] {_safe_text(summary.ip)}"
    return output.replace(
        ip_label,
        colorize(ip_label, "yellow", enabled=use_color),
        1,
    )
def render_banner(
    *,
    large: bool = False,
    use_color: bool = False,
) -> str:
    """
    Renders the application identity using the installed package version.

    Combines the eye with the ASCII wordmark for help output.
    Uses the eye and a plain application name for normal execution.

    Args:
        large (bool): Include the large ASCII wordmark.
        use_color (bool): Apply ANSI yellow to the artwork.

    Returns:
        str: Multiline application banner.
    """
    try:
        package_version = version("logsentry")
    except PackageNotFoundError:
        package_version = "development"

    eye = r"""
           __..---..__
       _.-'    /|\    '-._
     <(       ( | )       )>
       '-._    \|/    _.-'
           ''-------''
""".strip("\n").splitlines()

    wordmark = r"""
 _                ____             _
| |    ___   __ _/ ___|  ___ _ __ | |_ _ __ _   _
| |   / _ \ / _` \___ \ / _ \ '_ \| __| '__| | | |
| |__| (_) | (_| |___) |  __/ | | | |_| |  | |_| |
|_____\___/ \__, |____/ \___|_| |_|\__|_|   \__, |
            |___/                           |___/
""".strip("\n").splitlines()

    name = f"LogSentry v{package_version}"

    if not large:
        lines = []
        for index, line in enumerate(eye):
            artwork = colorize(line, "yellow", enabled=use_color)
            suffix = f"  {name}" if index == 2 else ""
            lines.append(artwork + suffix)
        return "\n".join(lines)

    left_lines = eye + [""]
    left_width = max(len(line) for line in eye)
    lines = [
        left.ljust(left_width) + right
        for left, right in zip(left_lines, wordmark)
    ]
    artwork = colorize("\n".join(lines), "yellow", enabled=use_color)
    return f"{artwork}\n\n{name}"
