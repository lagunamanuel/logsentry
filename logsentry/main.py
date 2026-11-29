import argparse
import time
import os
import sys
from logsentry.api import check_ip_virustotal
from logsentry.parser import analyze_log, is_public_ip
from logsentry.reporter import context_fields
from logsentry.terminal import (
    colorize,
    detect_terminal,
    render_banner,
    render_ip_context,
)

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
        return f"{banner}\n\n{help_text}"

def main() -> None:
    """
    Main entry point for LogSentry.

    Handles argument parsing, environment variable validation,
    extracts suspicious IPs from the provided log file, and
    orchestrates the VirusTotal API checks.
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

    args = parser.parse_args()
    capabilities = detect_terminal(sys.stdout)

    if args.window is not None and args.window <= 0:
        parser.exit(
            2,
            "[!] Error: --window must be a positive number of seconds\n",
        )

    if args.threshold <= 0:
        parser.exit(
            2,
            "[!] Error: --threshold must be positive\n",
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
            parser.exit(2, f"[!] Error: Cannot compare input/output paths: {exc}\n")

        if same_file:
            parser.exit(
                2,
                "[!] Error: --output must not refer to the input log file\n",
            )

    if not args.no_vt and not os.environ.get("VT_API_KEY"):
        parser.exit(
            2,
            "[!] Error: VT_API_KEY environment variable is not set.\n"
            "[*] Set VT_API_KEY or use --no-vt for local mode.\n",
        )
    if sys.stdout.isatty():
        print(
            render_banner(use_color=capabilities.use_color),
            flush=True,
        )
    print(
        "\n" + colorize(
            "[SCAN] ANALYSIS",
            "cyan",
            enabled=capabilities.use_color,
        )
    )
    print("-" * 72)
    print(f"File        {args.log}")
    detection_mode = (
        f"{args.window}-second window"
        if args.window is not None
        else "Whole file"
    )
    print(f"Threshold   {args.threshold} attempts - {detection_mode}")
    print(
        "VirusTotal  "
        + ("Disabled (--no-vt)" if args.no_vt else "Enabled - Sequential")
    )

    started_at = time.monotonic()
    exported_size = None
    try:
        summaries = analyze_log(
            args.log,
            args.threshold,
            window_seconds=args.window,
        )
    except (OSError, UnicodeDecodeError) as exc:
        parser.exit(
            1,
            f"[!] Error: Cannot read log file '{args.log}': {exc}\n",
        )
    except ValueError as exc:
        parser.exit(2, f"[!] Error: {exc}\n")

    print(f"[*] Found {len(summaries)} unique IPs.")
    print(
        "\n" + colorize(
            "[RESULTS] DETECTED IPs",
            "cyan",
            enabled=capabilities.use_color,
        )
    )
    print("-" * 72)

    total = len(summaries)
    results = []
    interrupted = False

    try:
        for index, summary in enumerate(summaries):
            ip = summary.ip
            context = context_fields(summary)
            print()
            print(
                render_ip_context(
                    summary,
                    use_unicode=capabilities.use_unicode,
                    use_color=capabilities.use_color,
                ),
                flush=True,
            )

            if args.no_vt:
                result = {"ip": ip, "malicious_engines": "N/A"}
            elif not is_public_ip(ip):
                print(
                    f"[*] IP {ip} is not publicly routable, "
                    "skipping VirusTotal"
                )
                result = {"ip": ip, "malicious_engines": "N/A"}
            else:
                print(f"\n[*] Checking IP: {ip}...")
                vt_data = check_ip_virustotal(ip)
                result = evaluate_vt_data(ip, vt_data)

            result.update(context)
            results.append(result)


            if summary.timestamps_mixed:
                print(
                    f"[!] Warning: Mixed timestamp awareness for {ip}; "
                    "global first/last timestamps are unavailable.",
                    file=sys.stderr,
                )



            if (
                    index < total - 1
                    and not args.premium
                    and not args.no_vt
                    and is_public_ip(ip)
            ):
                for remaining in range(15, 0, -1):
                    print(
                        f"\r[!] Rate limit: waiting {remaining}s...",
                        end="",
                        flush=True,
                    )
                    time.sleep(1)
                print()
    except KeyboardInterrupt:
        interrupted = True
        print(
            "\n[!] Interrupted by user. Saving completed results if requested.",
            file=sys.stderr,
        )
    print(
        "\n" + colorize(
            "[SUMMARY] EXECUTION",
            "cyan",
            enabled=capabilities.use_color,
        )
    )
    print("-" * 72)
    if args.output and results:
        from logsentry.reporter import export_to_csv

        try:
            export_to_csv(results, args.output)
        except OSError as exc:
            parser.exit(
                1,
                f"[!] Error: Cannot write CSV file '{args.output}': {exc}\n",
            )

        print(f"\n[*] Results exported to {args.output}")
        try:
            exported_size = os.path.getsize(args.output)
        except OSError as exc:
            print(
                f"[!] Warning: Could not determine CSV size: {exc}",
                file=sys.stderr,
            )
    elapsed_seconds = int(time.monotonic() - started_at)
    hours, remainder = divmod(elapsed_seconds, 3600)
    minutes, seconds = divmod(remainder, 60)

    print(f"\n[*] Elapsed time: {hours}:{minutes:02d}:{seconds:02d}")

    if exported_size is not None:
        print(f"[*] CSV size: {exported_size} bytes")
    if interrupted:
        raise SystemExit(130)


def evaluate_vt_data(ip: str, vt_data: dict) -> dict:
    """
    Evaluates a VirusTotal response and returns a reporting summary.

    Returns 'N/A' when a valid malicious-engine count is unavailable,
    so failed lookups cannot be confused with zero detections.

    Args:
        ip (str): The IP address that was checked.
        vt_data (dict): The JSON response payload from VirusTotal.

    Returns:
        dict: A summary with 'ip' and 'malicious_engines' keys.
    """
    try:
        malicious = vt_data["data"]["attributes"]["last_analysis_stats"]["malicious"]
    except (KeyError, TypeError):
        malicious = None

    if (
            not isinstance(malicious, int)
            or isinstance(malicious, bool)
            or malicious < 0
    ):
        print(f"[!] Error: Could not retrieve valid VirusTotal data for {ip}")
        return {"ip": ip, "malicious_engines": "N/A"}

    if malicious > 0:
        print(
            f"[!] Suspicious IP detected: {ip} -> "
            f"VirusTotal: {malicious} engines flagged as malicious"
        )
    else:
        print(f"[-] IP {ip} -> VirusTotal: clean")

    return {"ip": ip, "malicious_engines": malicious}


if __name__ == "__main__":
    main()
