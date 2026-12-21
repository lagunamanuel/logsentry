"""
Command-line arguments, validation and help presentation.
"""

import argparse
import os
import sys
from pathlib import Path
from typing import Optional
from logsentry.branding import render_banner
from logsentry.parser import normalize_ip
from logsentry.terminal import colorize, detect_terminal


class LogSentryArgumentParser(argparse.ArgumentParser):
    """
    Adds application branding to interactive help output.

    Keeps redirected help and argument errors free of decorative banners.
    """

    def format_help(self) -> str:
        """
        Formats help with optional branding and colored section headings.

        Keeps redirected output free of decorative artwork and ANSI colors.

        Returns:
            str: Formatted command help.
        """
        help_text = super().format_help()
        if not sys.stdout.isatty():
            return help_text

        capabilities = detect_terminal(sys.stdout)
        headings = (
            "options:",
            "INPUT AND DETECTION:",
            "VIRUSTOTAL AND DISPLAY:",
            "OUTPUT:",
            "EXAMPLES",
        )
        for heading in headings:
            decorated = colorize(
                heading,
                "cyan",
                enabled=capabilities.use_color,
            )
            help_text = help_text.replace(
                f"\n{heading}\n",
                f"\n{decorated}\n",
                1,
            )

        banner = render_banner(
            large=True,
            use_color=capabilities.use_color,
        )
        return f"\n{banner}\n\n{help_text}"

    def error(self, message: str) -> None:
        """
        Reports argument errors using the application's error indicator.

        Args:
            message (str): Argument-parser diagnostic.

        Raises:
            SystemExit: With status 2 after displaying usage and the error.
        """
        self.print_usage(sys.stderr)
        self.exit(2, f"[ERROR] {message}\n")

    def exit(
        self,
        status: int = 0,
        message: Optional[str] = None,
    ) -> None:
        """
        Applies stderr's color policy before terminating the command.

        Args:
            status (int): Process exit status.
            message (Optional[str]): Diagnostic to display before exiting.

        Raises:
            SystemExit: With the requested status.
        """
        if message and status != 0:
            message = colorize(
                message,
                "red",
                enabled=detect_terminal(sys.stderr).use_color,
            )
        super().exit(status, message)


def demo_log_path() -> str:
    """
    Return the synthetic SSH log path for development or installation.

    Returns:
        str: Path to the bundled demonstration log.
    """
    project_root = Path(__file__).resolve().parent.parent

    if (project_root / "pyproject.toml").is_file():
        return str(project_root / "examples" / "auth.log")

    return str(
        Path(sys.prefix)
        / "share"
        / "doc"
        / "logsentry"
        / "examples"
        / "auth.log"
    )


def build_parser() -> LogSentryArgumentParser:
    """
    Builds the command-line parser without reading arguments or log files.

    Returns:
        LogSentryArgumentParser: Parser with supported options and help.
    """
    parser = LogSentryArgumentParser(
        description=(
            "Analyze SSH authentication failures locally, "
            "with optional VirusTotal enrichment."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "EXAMPLES\n"
            "  logsentry --demo\n"
            "  logsentry -l auth.log\n"
            "  logsentry -l auth.log -t 5 -w 300 -o results.csv\n"
            "  logsentry -l auth.log --vt --local-first -o results.csv\n"
            "  logsentry -l auth.log --ip 8.8.8.8 --ip 1.1.1.1\n"
            "  logsentry -l auth.log --ip 8.8.8.8 -e\n"
            "  logsentry -l auth.log -t 5 -w 60 --evidence-all\n"
            "\n"
            "Local analysis is the default.\n"
            "Set VT_API_KEY to use --vt or --vt-premium.\n"
            "The output path must include a filename, e.g. results.csv."
        ),
    )

    # Python 3.14+ adds automatic help colors. Use our own policy.
    if hasattr(parser, "color"):
        parser.color = False

    detection = parser.add_argument_group("INPUT AND DETECTION")
    source = detection.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "-l", "--log",
        metavar="LOG",
        help="Path to the log file to analyze",
    )
    source.add_argument(
        "--demo",
        action="store_true",
        help="Analyze the bundled synthetic SSH log offline",
    )
    detection.add_argument(
        "-t", "--threshold",
        type=int,
        default=5,
        metavar="N",
        help="Minimum failed-attempt count per IP (default: 5)",
    )
    detection.add_argument(
        "-w", "--window",
        type=int,
        metavar="SECONDS",
        help="Require the threshold within this many seconds",
    )
    detection.add_argument(
        "--ip",
        action="append",
        metavar="IP",
        help="Only analyze this IPv4 or IPv6 address; repeat to select multiple addresses",
    )

    enrichment = parser.add_argument_group("VIRUSTOTAL AND DISPLAY")
    vt_modes = enrichment.add_mutually_exclusive_group()
    vt_modes.add_argument(
        "--vt",
        dest="vt_mode",
        action="store_const",
        const="standard",
        default=None,
        help="Enable VirusTotal lookups with delays; requires VT_API_KEY",
    )
    vt_modes.add_argument(
        "--vt-premium",
        dest="vt_mode",
        action="store_const",
        const="premium",
        help="Enable VirusTotal without delays; requires appropriate API quota",
    )
    enrichment.add_argument(
        "--local-first",
        action="store_true",
        help="Show all local context before enrichment; only affects VT modes",
    )

    output = parser.add_argument_group("OUTPUT")
    output.add_argument(
        "-e", "--evidence",
        action="store_true",
        help="Show up to 5 counted attempts per IP with source lines",
    )
    output.add_argument(
        "--evidence-all",
        action="store_true",
        help=(
            "Show all evidence in the selected scope; "
            "may use more memory and produce large output"
        ),
    )
    output.add_argument(
        "-o", "--output",
        action="append",
        metavar="FILE",
        help=(
            "Export completed results, including requested evidence; "
            "use .json for JSON or CSV otherwise. "
            "Repeat to export multiple files"
        ),
    )
    return parser

def _same_path(first: str, second: str) -> bool:
    """Check whether two paths refer to the same destination."""
    if os.path.realpath(first) == os.path.realpath(second):
        return True

    return (
        os.path.exists(first)
        and os.path.exists(second)
        and os.path.samefile(first, second)
    )



def validate_args(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
) -> None:
    """
    Validates detection parameters, output paths and API credentials.

    Rejects an output path referring to the input log before any analysis
    or export can occur. Does not read log contents or query VirusTotal.

    Args:
        parser (argparse.ArgumentParser): Parser used to report errors.
        args (argparse.Namespace): Parsed command-line arguments.

    Raises:
        SystemExit: With status 2 when validation fails.
    """
    if args.demo:
        if args.vt_mode is not None:
            parser.exit(
                2,
                "[ERROR] VirusTotal is not compatible with --demo\n",
            )

        args.log = demo_log_path()

    if args.window is not None and args.window <= 0:
        parser.exit(
            2,
            "[ERROR] --window must be a positive number of seconds\n",
        )

    if args.threshold <= 0:
        parser.exit(
            2,
            "[ERROR] --threshold must be positive\n",
        )
    if args.ip is not None:
        try:
            args.ip = {normalize_ip(value) for value in args.ip}
        except ValueError as exc:
            parser.exit(
                2,
                f"[ERROR] --ip requires valid IPv4 or IPv6 addresses: {exc}\n",
            )
    if args.output:
        destinations = []

        try:
            for path in args.output:
                if not os.path.basename(path):
                    parser.exit(
                        2,
                        "[ERROR] --output requires a filename\n",
                    )

                if _same_path(args.log, path):
                    parser.exit(
                        2,
                        "[ERROR] --output must not refer to the input log file\n",
                    )

                if any(_same_path(path, other) for other in destinations):
                    parser.exit(
                        2,
                        f"[ERROR] Duplicate output destination: {path!r}\n",
                    )

                destinations.append(path)

        except OSError as exc:
            parser.exit(2, f"[ERROR] Cannot compare input/output paths: {exc}\n")

    if args.vt_mode is not None and not os.environ.get("VT_API_KEY"):
        parser.exit(
            2,
            "[ERROR] VT_API_KEY environment variable is not set.\n"
            "        Omit --vt and --vt-premium for local analysis.\n",
        )
