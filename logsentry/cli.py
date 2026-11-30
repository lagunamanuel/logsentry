"""
Command-line arguments, validation and help presentation.
"""

import argparse
import os
import sys
from typing import Optional

from logsentry.branding import render_banner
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


def build_parser() -> LogSentryArgumentParser:
    """
    Builds the command-line parser without reading arguments or log files.

    Returns:
        LogSentryArgumentParser: Parser with supported options and help.
    """
    parser = LogSentryArgumentParser(
        description=(
            "Analyze SSH authentication failures and enrich IPs "
            "with VirusTotal."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "EXAMPLES\n"
            "  logsentry -l auth.log --no-vt\n"
            "  logsentry -l auth.log -t 5 -w 300 -o results.csv\n"
            "  logsentry -l auth.log --local-first -o results.csv\n"
            "\n"
            "Set VT_API_KEY for VirusTotal lookups, or use --no-vt.\n"
            "The output path must include a filename, e.g. results.csv."
        ),
    )

    # Python 3.14+ adds automatic help colors. Use our own policy.
    if hasattr(parser, "color"):
        parser.color = False

    detection = parser.add_argument_group("INPUT AND DETECTION")
    detection.add_argument(
        "-l", "--log",
        required=True,
        metavar="LOG",
        help="Path to the log file to analyze",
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

    enrichment = parser.add_argument_group("VIRUSTOTAL AND DISPLAY")
    enrichment.add_argument(
        "--no-vt",
        action="store_true",
        help="Local analysis only; skip VirusTotal lookups",
    )
    enrichment.add_argument(
        "--local-first",
        action="store_true",
        help="Show all local context before VirusTotal lookups",
    )
    enrichment.add_argument(
        "--premium",
        action="store_true",
        help="Premium API only: skip the delay between lookups",
    )

    output = parser.add_argument_group("OUTPUT")
    output.add_argument(
        "-o", "--output",
        metavar="FILE",
        help="Export processed IPs and context to a CSV file",
    )
    return parser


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

    if args.output:
        try:
            same_file = (
                os.path.realpath(args.log)
                == os.path.realpath(args.output)
            )
            if (
                not same_file
                and os.path.exists(args.log)
                and os.path.exists(args.output)
            ):
                same_file = os.path.samefile(args.log, args.output)
        except OSError as exc:
            parser.exit(2, f"[ERROR] Cannot compare input/output paths: {exc}\n")

        if same_file:
            parser.exit(
                2,
                "[ERROR] --output must not refer to the input log file\n",
            )

    if not args.no_vt and not os.environ.get("VT_API_KEY"):
        parser.exit(
            2,
            "[ERROR] VT_API_KEY environment variable is not set.\n"
            "        Set VT_API_KEY or use --no-vt for local mode.\n",
        )
