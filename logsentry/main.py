import time
import os
from logsentry.api import check_ip_virustotal
from logsentry.cli import build_parser, validate_args
from logsentry.display import ConsoleDisplay
from logsentry.parser import analyze_log, is_public_ip
from logsentry.reporter import context_fields


def main() -> None:
    """
    Main entry point for LogSentry.

    Handles argument parsing, environment variable validation,
    extracts suspicious IPs from the provided log file, and
    orchestrates the VirusTotal API checks.
    """

    parser = build_parser()
    args = parser.parse_args()
    validate_args(parser, args)
    display = ConsoleDisplay()
    display.start_analysis(args.log, args.threshold, args.window, args.no_vt)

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

    display.start_results(len(summaries))

    total = len(summaries)
    results = []
    interrupted = False

    try:
        for index, summary in enumerate(summaries):
            ip = summary.ip
            context = context_fields(summary)
            query_vt = not args.no_vt and is_public_ip(ip)

            if args.no_vt:
                display.show_ip(summary)
                result = {"ip": ip, "malicious_engines": "N/A"}
            elif not query_vt:
                display.show_ip(summary, "N/A - non-public IP")
                result = {"ip": ip, "malicious_engines": "N/A"}
            else:
                with display.lookup(summary) as lookup:
                    vt_data = check_ip_virustotal(ip, quiet=True)
                    result = evaluate_vt_data(ip, vt_data, quiet=True)
                    lookup.complete(result["malicious_engines"])

            result.update(context)
            results.append(result)

            if summary.timestamps_mixed:
                display.warn_mixed_timestamps(ip)

            if (
                index < total - 1
                and not args.premium
                and query_vt
            ):
                display.start_wait()
                for remaining in range(15, 0, -1):
                    display.wait_tick(remaining)
                    time.sleep(1)
                display.finish_wait()
    except KeyboardInterrupt:
        interrupted = True
        display.interrupted()
    display.start_summary()
    if args.output and results:
        from logsentry.reporter import export_to_csv

        try:
            export_to_csv(results, args.output)
        except OSError as exc:
            parser.exit(
                1,
                f"[!] Error: Cannot write CSV file '{args.output}': {exc}\n",
            )

        display.exported(args.output)
        try:
            exported_size = os.path.getsize(args.output)
        except OSError as exc:
            display.warn_export_size(exc)
    elapsed_seconds = int(time.monotonic() - started_at)
    display.finish(elapsed_seconds, exported_size)
    if interrupted:
        raise SystemExit(130)


def evaluate_vt_data(
    ip: str,
    vt_data: dict,
    *,
    quiet: bool = False,
) -> dict:
    """
    Evaluates a VirusTotal response and returns a reporting summary.

    Returns 'N/A' when a valid malicious-engine count is unavailable,
    so failed lookups cannot be confused with zero detections.

    Args:
        ip (str): The IP address that was checked.
        vt_data (dict): The VirusTotal response payload.
        quiet (bool): Suppress messages when the caller handles presentation.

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
        if not quiet:
            print(
                f"[!] Error: Could not retrieve valid "
                f"VirusTotal data for {ip}"
            )
        return {"ip": ip, "malicious_engines": "N/A"}

    if not quiet:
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
