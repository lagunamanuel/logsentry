import time
import os
import sys
from logsentry.api import check_ip_virustotal
from logsentry.cli import build_parser, validate_args
from logsentry.parser import analyze_log, is_public_ip
from logsentry.reporter import context_fields
from logsentry.terminal import (
    StatusSpinner,
    colorize,
    detect_terminal,
    render_banner,
    render_ip_context,
)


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
    capabilities = detect_terminal(sys.stdout)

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
            box_options = {
                "use_unicode": capabilities.use_unicode,
                "use_color": capabilities.use_color,
            }
            local_box = render_ip_context(summary, **box_options)
            local_lines = local_box.splitlines()
            query_vt = not args.no_vt and is_public_ip(ip)

            print()

            if args.no_vt:
                print(local_box, flush=True)
                result = {"ip": ip, "malicious_engines": "N/A"}

            elif not query_vt:
                print(
                    render_ip_context(
                        summary,
                        vt_status="N/A - non-public IP",
                        **box_options,
                    ),
                    flush=True,
                )
                result = {"ip": ip, "malicious_engines": "N/A"}

            else:
                status_index = len(local_lines) - 1
                pending_box = render_ip_context(
                    summary,
                    vt_status="Querying...",
                    **box_options,
                )
                pending_lines = pending_box.splitlines()

                frame_box = render_ip_context(
                    summary,
                    vt_status="? Querying...",
                    **box_options,
                )
                frame_template = frame_box.splitlines()[status_index]

                def render_frame(symbol: str) -> str:
                    return frame_template.replace(
                        "? Querying...",
                        f"{symbol} Querying...",
                        1,
                    )

                spinner = StatusSpinner(
                    stream=sys.stdout,
                    render_frame=render_frame,
                    width=72,
                )

                if spinner.enabled:
                    # Leave the status row for the animation worker.
                    print(
                        "\n".join(pending_lines[:status_index]),
                        flush=True,
                    )
                else:
                    # Redirected output receives a fixed progress message.
                    print(
                        "\n".join(pending_lines[:-2]),
                        flush=True,
                    )

                try:
                    with spinner:
                        vt_data = check_ip_virustotal(ip, quiet=True)
                        result = evaluate_vt_data(ip, vt_data, quiet=True)
                except KeyboardInterrupt:
                    interrupted_box = render_ip_context(
                        summary,
                        vt_status="Interrupted - not exported",
                        **box_options,
                    )
                    tail = "\n".join(
                        interrupted_box.splitlines()[status_index:]
                    )
                    print(
                        ("\r" if spinner.enabled else "") + tail,
                        flush=True,
                    )
                    raise

                malicious = result["malicious_engines"]
                status = (
                    "N/A - valid data unavailable"
                    if malicious == "N/A"
                    else f"{malicious} engines flagged"
                )
                completed_box = render_ip_context(
                    summary,
                    vt_status=status,
                    **box_options,
                )
                tail = "\n".join(
                    completed_box.splitlines()[status_index:]
                )

                # The worker has stopped before the final row is written.
                print(
                    ("\r" if spinner.enabled else "") + tail,
                    flush=True,
                )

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
                and query_vt
            ):
                interactive = (
                    sys.stdout.isatty()
                    and os.environ.get("TERM") != "dumb"
                )

                if not interactive:
                    print(
                        "[WAIT] Waiting 15s before the next VirusTotal lookup.",
                        flush=True,
                    )

                for remaining in range(15, 0, -1):
                    if interactive:
                        print(
                            f"\r[WAIT] Next VirusTotal lookup in "
                            f"{remaining:2d}s...",
                            end="",
                            flush=True,
                        )
                    time.sleep(1)

                if interactive:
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
