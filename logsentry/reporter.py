import csv
import json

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



def export_to_csv(data: list, filename: str) -> None:
    """Export summaries, adding detail columns when evidence is present."""
    fields = CSV_FIELDS
    if any("attempt_number" in row for row in data):
        fields = CSV_FIELDS + EVIDENCE_FIELDS

    with open(filename, mode="w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(data)
