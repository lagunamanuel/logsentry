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


def export_to_csv(data: list, filename: str) -> None:
    """Export results and local context with a fixed column order."""
    with open(filename, mode="w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(data)
