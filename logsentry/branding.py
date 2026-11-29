"""
Application artwork and installed-version branding.
"""

from importlib.metadata import PackageNotFoundError, version

from logsentry.terminal import colorize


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
