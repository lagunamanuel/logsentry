import csv
import json
import os
import stat
import tempfile
from contextlib import contextmanager, suppress
from typing import Optional
from logsentry.parser import IPSummary


CSV_FIELDS = [
    "ip",
    "malicious_engines",
    "total_attempts",
    "users",
    "first_seen",
    "last_seen",
    "window_start",
    "window_end",
    "window_attempts",
    "window_users",
]
EVIDENCE_FIELDS = [
    "evidence_log",
    "evidence_scope",
    "evidence_total_attempts",
    "evidence_shown_attempts",
    "attempt_number",
    "attempt_username",
    "attempt_timestamp",
    "source_line_numbers",
    "source_text",
]



def context_fields(summary: IPSummary) -> dict:
    """Serialize local context without including VirusTotal results."""
    window = summary.window
    return {
        "total_attempts": summary.total_attempts,
        "users": json.dumps(summary.users, sort_keys=True, ensure_ascii=True),
        "first_seen": (
            summary.first_seen.isoformat() if summary.first_seen else ""
        ),
        "last_seen": (
            summary.last_seen.isoformat() if summary.last_seen else ""
        ),
        "window_start": window.start.isoformat() if window else "",
        "window_end": window.end.isoformat() if window else "",
        "window_attempts": window.attempts if window else "",
        "window_users": (
            json.dumps(window.users, sort_keys=True, ensure_ascii=True)
            if window else ""
        ),
    }
def result_rows(summary: IPSummary, result: dict) -> list[dict]:
    """
    Builds export rows for one completed IP without modifying its result.

    Without evidence, returns the existing summary row. With evidence,
    returns one row per selected attempt, repeating the IP context.
    Correlated source lines remain together in a multiline CSV cell.
    """
    base = {**result, **context_fields(summary)}
    evidence = summary.evidence

    if evidence is None:
        return [base]

    common = {
        **base,
        "evidence_log": evidence.log_path,
        "evidence_scope": (
            "selected_window"
            if summary.window is not None
            else "whole_file"
        ),
        "evidence_total_attempts": evidence.total_attempts,
        "evidence_shown_attempts": len(evidence.attempts),
    }

    rows = []
    for index, attempt in enumerate(evidence.attempts, start=1):
        event = attempt.event
        rows.append({
            **common,
            "attempt_number": index,
            "attempt_username": event.username,
            "attempt_timestamp": (
                event.timestamp.isoformat()
                if event.timestamp is not None
                else ""
            ),
            "source_line_numbers": ";".join(
                str(source.line_number)
                for source in attempt.sources
            ),
            "source_text": "\n".join(
                source.text for source in attempt.sources
            ),
        })

    return rows

def json_result(
        summary: IPSummary,
        result: dict,
        *,
        vt_enabled: bool,
        query_vt: bool,
) -> dict:
    """Build a structured JSON result for one completed IP."""
    window = summary.window
    evidence = summary.evidence
    engines = result["malicious_engines"]

    if not vt_enabled:
        status = "disabled"
    elif not query_vt:
        status = "non_public"
    elif engines == "N/A":
        status = "error"
    else:
        status = "success"

    window_data = None
    if window is not None:
        window_data = {
            "start": window.start.isoformat(),
            "end": window.end.isoformat(),
            "attempts": window.attempts,
            "users": window.users,
        }

    evidence_data = None
    if evidence is not None:
        attempts = []

        for index, attempt in enumerate(evidence.attempts, start=1):
            event = attempt.event
            attempts.append({
                "number": index,
                "username": event.username,
                "timestamp": (
                    event.timestamp.isoformat()
                    if event.timestamp is not None
                    else None
                ),
                "sources": [
                    {
                        "line_number": source.line_number,
                        "text": source.text,
                    }
                    for source in attempt.sources
                ],
            })

        evidence_data = {
            "log_path": evidence.log_path,
            "scope": (
                "selected_window"
                if window is not None
                else "whole_file"
            ),
            "total_attempts": evidence.total_attempts,
            "shown_attempts": len(attempts),
            "attempts": attempts,
        }

    return {
        "ip": summary.ip,
        "total_attempts": summary.total_attempts,
        "users": summary.users,
        "first_seen": (
            summary.first_seen.isoformat()
            if summary.first_seen is not None
            else None
        ),
        "last_seen": (
            summary.last_seen.isoformat()
            if summary.last_seen is not None
            else None
        ),
        "window": window_data,
        "virustotal": {
            "status": status,
            "malicious_engines": (
                engines if status == "success" else None
            ),
        },
        "evidence": evidence_data,
    }

def json_report(
        results: list[dict],
        *,
        threshold: int,
        window_seconds: Optional[int],
        ip_filter: Optional[set[str]],
        assumed_year: Optional[int],
        vt_enabled: bool,
        evidence_limit: Optional[int],
        interrupted: bool,
) -> dict:
    """Build a versioned JSON report with analysis metadata."""
    if evidence_limit is None:
        evidence_mode = "all"
    elif evidence_limit == 0:
        evidence_mode = "disabled"
    else:
        evidence_mode = "sample"

    return {
        "schema_version": 1,
        "analysis": {
            "threshold": threshold,
            "window_seconds": window_seconds,
            "ip_filter": (
                sorted(ip_filter)
                if ip_filter is not None
                else None
            ),
            "assumed_year": assumed_year,
            "virustotal_enabled": vt_enabled,
            "evidence_mode": evidence_mode,
            "interrupted": interrupted,
        },
        "results": results,
    }



def _check_destination(filename: str) -> None:
    """Only replace regular files with a single directory entry."""
    try:
        info = os.lstat(filename)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode):
        raise OSError("Output must be a regular file, not a symlink or special file")
    if info.st_nlink != 1:
        raise OSError("Output file has multiple hard links")


@contextmanager
def _atomic_report(filename: str, *, newline=None):
    """Publish a private report only after the entire stream closes successfully."""
    _check_destination(filename)
    directory = os.path.dirname(filename) or "."
    temp = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline=newline, dir=directory,
        prefix=".logsentry-", delete=False,
    )
    try:
        with temp as stream:
            if os.name == "posix":
                os.fchmod(stream.fileno(), 0o600)
            yield stream
        _check_destination(filename)
        os.replace(temp.name, filename)
    except BaseException:
        # Ctrl+C must propagate after best-effort cleanup.
        with suppress(OSError):
            os.unlink(temp.name)
        raise


def export_to_csv(data: list, filename: str) -> None:
    """Export summaries, adding detail columns when evidence is present."""
    fields = CSV_FIELDS
    if any("attempt_number" in row for row in data):
        fields = CSV_FIELDS + EVIDENCE_FIELDS

    with _atomic_report(filename, newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(data)



def export_to_json(data: dict, filename: str) -> None:
    """Export a structured JSON report as a UTF-8 file."""
    with _atomic_report(filename) as file:
        json.dump(
            data,
            file,
            ensure_ascii=False,
            indent=2,
            allow_nan=False,
        )
        file.write("\n")
