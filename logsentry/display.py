"""
Application presentation without log analysis, API calls or CSV writes.
"""

import os
import sys
from typing import Optional, TextIO

from logsentry.boxes import (
    render_box_field,
    render_ip_context,
    render_lookup_context,
)
from logsentry.branding import render_banner
from logsentry.parser import IPSummary
from logsentry.terminal import (
    StatusSpinner,
    TerminalCapabilities,
    colorize,
    detect_terminal,
)


def report_vt_result(result: dict) -> None:
    """
    Prints the legacy standalone evaluation messages.

    Keeps compatibility with callers of main.evaluate_vt_data.
    Normal CLI lookups use their box presenter instead.

    Args:
        result (dict): Normalized IP and malicious-engine count or 'N/A'.
    """
    ip = result["ip"]
    malicious = result["malicious_engines"]
    if malicious == "N/A":
        print(
            f"[!] Error: Could not retrieve valid "
            f"VirusTotal data for {ip}"
        )
    elif malicious > 0:
        print(
            f"[!] Suspicious IP detected: {ip} -> "
            f"VirusTotal: {malicious} engines flagged as malicious"
        )
    else:
        print(f"[-] IP {ip} -> VirusTotal: clean")


class _IPBox:
    """
    Keeps rendered local context and formats its optional status separately.

    Renders the context once. The final spacer and border are retained so
    a live lookup can complete the box without counting context rows.
    """
    def __init__(
        self,
        summary: IPSummary,
        capabilities: TerminalCapabilities,
        *,
        compact: bool = False,
    ) -> None:
        self.width = 72
        self.use_unicode = capabilities.use_unicode
        renderer = render_lookup_context if compact else render_ip_context
        self._context = renderer(
            summary,
            width=self.width,
            use_unicode=self.use_unicode,
            use_color=capabilities.use_color,
        ).splitlines()
        self._footer = self._context.pop()
        self._spacer = self._context.pop()

    def opening(self) -> str:
        """Returns the context followed by space for a status field."""
        return "\n".join(self._context + [self._spacer])

    def status_rows(self, status: str) -> list[str]:
        """Returns rows for a trusted application-generated status."""
        return render_box_field(
            "VirusTotal",
            status,
            width=self.width,
            use_unicode=self.use_unicode,
        )

    def ending(self, status: str) -> str:
        """Returns the status field and the closing spacer and border."""
        return "\n".join(
            self.status_rows(status) + [self._spacer, self._footer]
        )

    def render(self, status: Optional[str] = None) -> str:
        """Returns a complete local box with an optional status field."""
        if status is not None:
            return self.opening() + "\n" + self.ending(status)
        return "\n".join(self._context + [self._spacer, self._footer])


class _LookupBox:
    """
    Owns the presentation lifecycle of one lookup, not the lookup itself.

    Stops animation before displaying a result or an interruption.
    Exceptions propagate to the application coordinator.
    """

    def __init__(self, box: _IPBox, stream: TextIO) -> None:
        self._box = box
        self._stream = stream
        self._status = "N/A - valid data unavailable"
        self._spinner = StatusSpinner(
            stream=stream,
            render_frame=self._render_frame,
            width=box.width,
        )

    def _render_frame(self, symbol: str) -> str:
        """Returns the active status row for a spinner symbol."""
        return self._box.status_rows(f"{symbol} Querying...")[0]

    def __enter__(self) -> "_LookupBox":
        """
        Displays local context and starts live or static progress.

        Returns:
            _LookupBox: Status presenter to complete after the lookup.
        """
        print(file=self._stream)
        print(self._box.opening(), file=self._stream, flush=True)
        if not self._spinner.enabled:
            print(
                "\n".join(self._box.status_rows("Querying...")),
                file=self._stream,
                flush=True,
            )
        try:
            self._spinner.__enter__()
        except KeyboardInterrupt:
            self._finish("Interrupted - not exported")
            raise
        return self

    def complete(self, malicious) -> None:
        """
        Records the completed result without writing during animation.

        Args:
            malicious (int or str): Valid engine count or 'N/A'.
        """
        if malicious == "N/A":
            self._status = "N/A - valid data unavailable"
        else:
            engine_label = "engine" if malicious == 1 else "engines"
            self._status = f"{malicious} {engine_label} flagged"

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        """
        Stops progress and closes a completed or interrupted box.

        Returns:
            bool: False, allowing exceptions to propagate.
        """
        self._spinner.__exit__(exc_type, exc_value, traceback)
        if exc_type is None or isinstance(exc_value, KeyboardInterrupt):
            status = (
                "Interrupted - not exported"
                if exc_type is not None
                else self._status
            )
            self._finish(status)
        return False

    def _finish(self, status: str) -> None:
        """Replaces the active status row and closes the existing box."""
        print(
            ("\r" if self._spinner.enabled else "") + self._box.ending(status),
            file=self._stream,
            flush=True,
        )


class ConsoleDisplay:
    """
    Presents analysis progress and results on the selected output streams.

    Does not query VirusTotal, decide lookup eligibility, sleep, retain
    export results or handle application exit codes.

    Args:
        stream (Optional[TextIO]): Normal output, defaulting to sys.stdout.
        error_stream (Optional[TextIO]): Diagnostics, defaulting to sys.stderr.
    """

    def __init__(
        self,
        stream: Optional[TextIO] = None,
        error_stream: Optional[TextIO] = None,
    ) -> None:
        self._stream = sys.stdout if stream is None else stream
        self._errors = sys.stderr if error_stream is None else error_stream
        self._capabilities = detect_terminal(self._stream)
        self._wait_interactive = False

    def _message(
        self,
        message: str,
        color: str,
        *,
        error: bool = False,
    ) -> None:
        """
        Writes a status message using its destination's color policy.

        Args:
            message (str): Application message including its status marker.
            color (str): Supported terminal color.
            error (bool): Write to the diagnostic stream instead of stdout.
        """
        stream = self._errors if error else self._stream
        capabilities = detect_terminal(stream)
        print(
            colorize(message, color, enabled=capabilities.use_color),
            file=stream,
        )

    def _section(self, title: str) -> None:
        """Writes a consistently styled application section."""
        print(
            "\n" + colorize(
                title, "cyan", enabled=self._capabilities.use_color,
            ),
            file=self._stream,
        )
        print("-" * 72, file=self._stream)

    def start_analysis(
        self,
        log_path: str,
        threshold: int,
        window_seconds: Optional[int],
        vt_enabled: bool,
        *,
        local_first: bool = False,
    ) -> None:
        """
        Displays branding and the selected analysis settings.

        Args:
            log_path (str): Input path selected by the user.
            threshold (int): Configured failed-attempt threshold.
            window_seconds (Optional[int]): Detection window, if enabled.
            vt_enabled (bool): Whether external lookups were explicitly enabled.
            local_first (bool): Display all local context before enrichment.
        """
        if self._stream.isatty():
            print(
                "\n" + render_banner(use_color=self._capabilities.use_color),
                file=self._stream,
                flush=True,
            )
        self._section("[SCAN] ANALYSIS")
        print(f"File        {log_path}", file=self._stream)
        mode = (
            f"{window_seconds}-second window"
            if window_seconds is not None
            else "Whole file"
        )
        print(f"Threshold   {threshold} attempts - {mode}", file=self._stream)
        vt_mode = (
            "Disabled (local analysis)"
            if not vt_enabled
            else (
                "Enabled - Local first"
                if local_first
                else "Enabled - Sequential"
            )
        )
        print(f"VirusTotal  {vt_mode}", file=self._stream)

    def start_results(self, count: int) -> None:
        """Displays the detection count and results heading."""
        self._message(f"[SCAN] Found {count} unique IPs.", "cyan")
        self._section("[RESULTS] DETECTED IPs")

    def start_lookups(self) -> None:
        """Introduces enrichment after all local context has been displayed."""
        self._section("[VT] VIRUSTOTAL LOOKUPS")

    def show_ip(
            self,
            summary: IPSummary,
            status: Optional[str] = None,
            *,
            compact: bool = False,
    ) -> None:
        """
        Displays a complete box without starting a lookup.

        Args:
            summary (IPSummary): IP and local authentication context.
            status (Optional[str]): VirusTotal status, or None to omit it.
            compact (bool): Display only the IP and optional status.
        """
        print(file=self._stream)
        box = _IPBox(
            summary,
            self._capabilities,
            compact=compact,
        )
        print(box.render(status), file=self._stream, flush=True)

    def lookup(
            self,
            summary: IPSummary,
            *,
            compact: bool = False,
    ) -> _LookupBox:
        """
        Creates a context manager for one lookup's presentation.

        Args:
            summary (IPSummary): IP and local authentication context.
            compact (bool): Omit local context from the lookup box.

        Returns:
            _LookupBox: Presenter whose complete method accepts the result.
        """
        return _LookupBox(
            _IPBox(
                summary,
                self._capabilities,
                compact=compact,
            ),
            self._stream,
        )

    def warn_assumed_year(self, year: int) -> None:
        """
        Explains the interpretation of valid yearless syslog timestamps.

        Args:
            year (int): Year actually used by the parser.
        """
        self._message(
            f"[WARN] Syslog timestamps lack a year; assumed {year}.\n"
            "       Year rollover is not inferred.",
            "yellow",
            error=True,
        )
    def warn_mixed_timestamps(self, ip: str) -> None:
        """Explains why global first/last timestamps are unavailable."""
        self._message(
            f"[WARN] Mixed timestamp awareness for {ip}; "
            "global first/last timestamps are unavailable.",
            "yellow",
            error=True,
        )

    def start_wait(self) -> None:
        """Displays static wait information when a countdown is unavailable."""
        self._wait_interactive = (
            self._stream.isatty() and os.environ.get("TERM") != "dumb"
        )
        if not self._wait_interactive:
            print(
                "[WAIT] Waiting 15s before the next VirusTotal lookup.",
                file=self._stream,
                flush=True,
            )

    def wait_tick(self, remaining: int) -> None:
        """Displays one countdown update without controlling the delay."""
        if self._wait_interactive:
            print(
                f"\r[WAIT] Next VirusTotal lookup in {remaining:2d}s...",
                end="",
                file=self._stream,
                flush=True,
            )

    def finish_wait(self) -> None:
        """Terminates an interactive countdown line."""
        if self._wait_interactive:
            print(file=self._stream)

    def interrupted(self) -> None:
        """Reports cancellation before the coordinator exports completed rows."""
        print(file=self._errors)
        self._message(
            "[WARN] Interrupted by user. Saving completed results if requested.",
            "yellow",
            error=True,
        )

    def start_summary(self) -> None:
        """Displays the execution summary heading."""
        self._section("[SUMMARY] EXECUTION")

    def exported(self, path: str) -> None:
        """Reports a successfully written export."""
        print(file=self._stream)
        self._message(f"[FILE] Results exported to {path}", "cyan")

    def export_size(self, file_format: str, size: int) -> None:
        """Displays the size of a successfully written export."""
        self._message(
            f"[FILE] {file_format} size: {size} bytes",
            "cyan",
        )

    def warn_export_size(
            self,
            file_format: str,
            error: OSError,
    ) -> None:
        """Reports an unavailable file size without treating export as failed."""
        self._message(
            f"[WARN] Could not determine {file_format} size: {error}",
            "yellow",
            error=True,
        )

    def finish(self, elapsed_seconds: int) -> None:
        """Displays the total elapsed execution time."""
        hours, remainder = divmod(elapsed_seconds, 3600)
        minutes, seconds = divmod(remainder, 60)
        print(file=self._stream)
        self._message(
            f"[DONE] Elapsed time: {hours}:{minutes:02d}:{seconds:02d}",
            "green",
        )
