import time
import os
from logsentry.api import check_ip_virustotal, summarize_vt_data
from logsentry.cli import build_parser, validate_args
from logsentry.display import ConsoleDisplay, report_vt_result
from logsentry.parser import AnalysisDiagnostics, analyze_log, is_public_ip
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
    vt_enabled = args.vt_mode is not None
    premium = args.vt_mode == "premium"
    local_first = args.local_first and vt_enabled
    evidence_limit = (
        None
        if args.evidence_all
        else 5
        if args.evidence
        else 0
    )
    display.start_analysis(
        args.log,
        args.threshold,
        args.window,
        vt_enabled,
        local_first=local_first,
    )
    started_at = time.monotonic()
    exported_size = None
    diagnostics = AnalysisDiagnostics()
    try:
        summaries = analyze_log(
            args.log,
            args.threshold,
            window_seconds=args.window,
            diagnostics=diagnostics,
            ip_filter=args.ip,
            evidence_limit=evidence_limit,
        )
    except (OSError, UnicodeDecodeError) as exc:
        parser.exit(
            1,
            f"[ERROR] Cannot read log file '{args.log}': {exc}\n",
        )
    except ValueError as exc:
        parser.exit(2, f"[ERROR] {exc}\n")

    if diagnostics.assumed_year is not None:
        display.warn_assumed_year(diagnostics.assumed_year)
    display.start_results(len(summaries))

    total = len(summaries)
    results = []
    interrupted = False

    try:
        if local_first:
            for summary in summaries:
                display.show_ip(summary)
                if summary.timestamps_mixed:
                    display.warn_mixed_timestamps(summary.ip)

            if summaries:
                display.start_lookups()

        for index, summary in enumerate(summaries):
            ip = summary.ip
            context = context_fields(summary)
            query_vt = vt_enabled and is_public_ip(ip)

            if not vt_enabled:
                display.show_ip(summary)
                result = {"ip": ip, "malicious_engines": "N/A"}
            elif not query_vt:
                display.show_ip(
                    summary,
                    "N/A - non-public IP",
                    compact=local_first,
                )
                result = {"ip": ip, "malicious_engines": "N/A"}
            else:
                with display.lookup(
                    summary,
                    compact=local_first,
                ) as lookup:
                    vt_data = check_ip_virustotal(ip, quiet=True)
                    result = summarize_vt_data(ip, vt_data)
                    lookup.complete(result["malicious_engines"])

            result.update(context)
            results.append(result)

            if summary.timestamps_mixed and not local_first:
                display.warn_mixed_timestamps(ip)

            if (
                index < total - 1
                and not premium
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
                f"[ERROR] Cannot write CSV file '{args.output}': {exc}\n",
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
    Preserves the standalone evaluation and reporting interface.

    Delegates data interpretation to the API module and messages to the
    presentation module. Normal CLI processing uses the pure summarizer.

    Args:
        ip (str): The IP address that was checked.
        vt_data (dict): The VirusTotal response payload.
        quiet (bool): Suppress messages when the caller handles presentation.

    Returns:
        dict: A summary with 'ip' and 'malicious_engines' keys.
    """
    result = summarize_vt_data(ip, vt_data)
    if not quiet:
        report_vt_result(result)
    return result


if __name__ == "__main__":
    main()
