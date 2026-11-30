"""
Pure formatting of authentication context and fixed-width box fields.
"""

import json
import textwrap
from typing import Optional

from logsentry.parser import IPSummary
from logsentry.terminal import colorize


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
def render_lookup_context(
    summary: IPSummary,
    *,
    width: int = 72,
    use_unicode: bool = True,
    use_color: bool = False,
) -> str:
    """
    Renders an IP-only box for a separate enrichment phase.

    Omits local authentication context. The presenter can insert a
    VirusTotal status before the closing spacer and border.

    Args:
        summary (IPSummary): Summary whose IP identifies the lookup.
        width (int): Total box width, including borders.
        use_unicode (bool): Use Unicode borders instead of ASCII.
        use_color (bool): Highlight the IP using ANSI yellow.

    Returns:
        str: Multiline box identifying the IP without local context.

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

    ip_label = f"[IP] {_safe_text(summary.ip)}"
    title = f"{horizontal} {ip_label} "
    title_fits = len(title) <= width - 2
    top = (
        title.ljust(width - 2, horizontal)
        if title_fits
        else horizontal * (width - 2)
    )
    lines = [f"{top_left}{top}{top_right}"]
    inner_width = width - 4
    spacer = f"{vertical} {' ' * inner_width} {vertical}"

    if not title_fits:
        lines.append(spacer)
        for part in textwrap.wrap(
            ip_label,
            width=inner_width,
            break_long_words=True,
            break_on_hyphens=False,
        ):
            lines.append(
                f"{vertical} {part.ljust(inner_width)} {vertical}"
            )

    lines.extend([
        spacer,
        f"{bottom_left}{horizontal * (width - 2)}{bottom_right}",
    ])
    return "\n".join(lines).replace(
        ip_label,
        colorize(ip_label, "yellow", enabled=use_color),
        1,
    )
