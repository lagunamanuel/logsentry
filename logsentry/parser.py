import re

from collections import Counter, defaultdict
import ipaddress
from datetime import datetime, timedelta
from typing import Optional
from dataclasses import dataclass

# Markers that identify a failed SSH authentication attempt in auth logs
FAILED_LOGIN_MARKERS = ("Failed password", "Invalid user")

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

# Classic syslog timestamp, e.g. "Jul 20 08:12:01" (the log line carries no year)
SYSLOG_TIMESTAMP = re.compile(r'^(' + '|'.join(MONTHS) + r')\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})')

# ISO 8601 timestamp, e.g. "2026-07-20T08:12:01+02:00"
ISO_TIMESTAMP = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?')

# Matches failed/accepted SSH authentication lines, capturing username and IP:
#   "Failed password for root from 1.2.3.4"
#   "Failed password for invalid user admin from 1.2.3.4"
#   "Accepted publickey for manuel from 1.2.3.4"
#   "Invalid user admin from 1.2.3.4"
# Capture the complete source token; parse_event validates and normalizes it.
EVENT_PATTERN = re.compile(
    r'(?:(?P<kind>Failed|Accepted) \S+ for (?:invalid user )?|Invalid user )'
    r'(?P<username>\S+) from (?P<ip>\S+)'
)


@dataclass(frozen=True)
class LogEvent:
    """A parsed SSH authentication event."""
    ip: str
    kind: str  # "failed" or "accepted"
    username: str
    timestamp: Optional[datetime]

@dataclass(frozen=True)
class SourceLine:
    """Original log text and its one-based physical line number."""
    line_number: int
    text: str


@dataclass(frozen=True)
class AttemptEvidence:
    """One counted attempt and the original lines that support it."""
    event: LogEvent
    sources: tuple[SourceLine, ...]


@dataclass(frozen=True)
class EvidenceSummary:
    """Evidence from the whole file or the selected activity window."""
    log_path: str
    total_attempts: int
    attempts: tuple[AttemptEvidence, ...]


@dataclass(frozen=True)
class _FailedEntry:
    """Counted-event candidate with optional source references."""
    line_number: int
    event: LogEvent
    replaced_line_number: Optional[int] = None
    sources: tuple[SourceLine, ...] = ()

@dataclass(frozen=True)
class WindowSummary:
    """Counted failures in the selected time window."""
    start: datetime
    end: datetime
    attempts: int
    users: dict[str, int]


@dataclass(frozen=True)
class IPSummary:
    """Context for an IP that meets the detection threshold."""
    ip: str
    total_attempts: int
    users: dict[str, int]
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    timestamps_mixed: bool = False
    window: Optional[WindowSummary] = None
    evidence: Optional[EvidenceSummary] = None

@dataclass
class AnalysisDiagnostics:
    """
    Stores interpretation assumptions recorded during one analysis.

    Attributes:
        assumed_year (Optional[int]): Year used for valid, yearless
            timestamps in failed authentication events, or None.
    """
    assumed_year: Optional[int] = None


def is_failed_login(line: str) -> bool:
    """
    Returns True if the log line records a failed authentication attempt.

    Args:
        line (str): A single line from the log file.

    Returns:
        bool: True if the line contains a known failed-login marker.
    """
    return any(marker in line for marker in FAILED_LOGIN_MARKERS)

def normalize_ip(raw_ip: str) -> str:
    """
    Validate and normalize an IPv4 or IPv6 address.

    IPv4-mapped IPv6 addresses are represented as IPv4.
    Scoped addresses and non-canonical IPv4 components are rejected.

    Raises:
        ValueError: If the address is invalid or unsupported.
    """
    if "%" in raw_ip:
        raise ValueError("Scoped IP addresses are not supported")

    if "." in raw_ip:
        ipv4_part = raw_ip.rsplit(":", 1)[-1]
        if str(ipaddress.IPv4Address(ipv4_part)) != ipv4_part:
            raise ValueError("Non-canonical IPv4 address")

    address = ipaddress.ip_address(raw_ip)

    if isinstance(address, ipaddress.IPv6Address):
        mapped = address.ipv4_mapped
        if mapped is not None:
            return str(mapped)

    return str(address)


def is_public_ip(ip: str) -> bool:
    """
    Returns True for globally routable unicast addresses.

    Non-global, multicast, reserved and site-local IPv6 addresses
    are excluded from VirusTotal lookups. Invalid strings also
    return False.

    Args:
        ip (str): The IP address to classify.

    Returns:
        bool: Whether the address is eligible for a public-IP lookup.
    """
    try:
        address = ipaddress.ip_address(ip)

        if isinstance(address, ipaddress.IPv6Address):
            if address.is_reserved or address.is_site_local:
                return False
            if address in ipaddress.IPv6Network("3fff::/20"):
                return False

        return address.is_global and not address.is_multicast
    except ValueError:
        return False


def parse_timestamp(line: str, year: Optional[int] = None) -> Optional[datetime]:
    """
    Extracts the timestamp at the start of a log line.

    Supports classic syslog ("Jul 20 08:12:01") and ISO 8601
    ("2026-07-20T08:12:01+02:00") formats. Syslog lines carry no year,
    so `year` is used (defaults to the current year).

    Args:
        line (str): A single line from the log file.
        year (Optional[int]): Year to assume for syslog timestamps.

    Returns:
        Optional[datetime]: The parsed timestamp, or None if the line has
        no recognisable timestamp.
    """
    iso = ISO_TIMESTAMP.match(line)
    if iso:
        try:
            # fromisoformat rejects a trailing "Z" before Python 3.11
            return datetime.fromisoformat(iso.group().replace("Z", "+00:00"))
        except ValueError:
            return None

    syslog = SYSLOG_TIMESTAMP.match(line)
    if syslog:
        month, day, hour, minute, second = syslog.groups()
        try:
            return datetime(year or datetime.now().year, MONTHS.index(month) + 1,
                            int(day), int(hour), int(minute), int(second))
        except ValueError:
            return None

    return None


def parse_event(line: str, year: Optional[int] = None) -> Optional[LogEvent]:
    """
    Parses a single log line into a LogEvent.

    Recognises failed and accepted SSH authentication lines, including
    attempts against non-existent users ("Invalid user ...").

    Args:
        line (str): A single line from the log file.
        year (Optional[int]): Year to assume for syslog timestamps.

    Returns:
        Optional[LogEvent]: The parsed event, or None if the line is not
        an authentication event.
    """
    match = EVENT_PATTERN.search(line)
    if not match:
        return None

    try:
        ip = normalize_ip(match.group("ip"))
    except ValueError:
        return None

    kind = "accepted" if match.group("kind") == "Accepted" else "failed"
    return LogEvent(
        ip=ip,
        kind=kind,
        username=match.group("username"),
        timestamp=parse_timestamp(line, year),
    )


def parse_events(log_path: str, year: Optional[int] = None) -> list[LogEvent]:
    """
    Reads an SSH authentication log into structured events.

    Preserves file order and events without timestamps.
    Lines not recognised by parse_event are ignored.

    Args:
        log_path (str): Path to the log file.
        year (Optional[int]): Year to assume for syslog timestamps.

    Returns:
        list[LogEvent]: Failed and accepted authentication events.

    Raises:
        OSError: If the log file cannot be opened or read.
    """
    if year is None:
        year = datetime.now().year

    events = []

    with open(log_path, "r", encoding="utf-8") as file:
        for line in file:
            event = parse_event(line, year)
            if event is not None:
                events.append(event)

    return events


def has_burst(
        timestamps: list[datetime],
        threshold: int,
        window_seconds: int,
) -> bool:
    """
    Checks whether enough timestamps fall within a time window.

    The caller must supply failed-login timestamps for a single IP.
    The window boundary is inclusive. Input order is not modified.

    Args:
        timestamps (list[datetime]): Timestamps to examine.
        threshold (int): Minimum number of occurrences.
        window_seconds (int): Maximum duration between first and last occurrence.

    Returns:
        bool: True if any group reaches the threshold within the window.

    Raises:
        ValueError: If threshold or window_seconds is not positive, or
            timezone-aware and naive timestamps are mixed.
    """
    if threshold <= 0:
        raise ValueError("threshold must be positive")

    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")

    awareness = {timestamp.utcoffset() is not None for timestamp in timestamps}
    if len(awareness) > 1:
        raise ValueError("Cannot mix timezone-aware and naive timestamps")

    ordered = sorted(timestamps)
    window = timedelta(seconds=window_seconds)

    for end in range(threshold - 1, len(ordered)):
        start = end - threshold + 1
        if ordered[end] - ordered[start] <= window:
            return True

    return False


# Match the SSH process after a supported timestamp.
_SSH_PROCESS = re.compile(r"\s+(\S+) sshd(?:-session)?\[(\d+)\]:\s+")
_SOURCE_PORT = re.compile(r"\s+port (\S+)")
_CONNECTION_END = (
    "Connection closed",
    "Connection reset",
    "Disconnected from",
    "Received disconnect",
)
_INVALID_USER_MATCH_SECONDS = 5


def _iter_failed_entries(
    lines,
    *,
    window_mode,
    diagnostics: Optional[AnalysisDiagnostics] = None,
    capture_sources: bool = False,
):
    """
    Yields failed-event candidates with optional source references.

    Args:
        lines: Iterable of log lines.
        window_mode (bool): Whether time-window detection is enabled.
        diagnostics (Optional[AnalysisDiagnostics]): Analysis metadata
            updated without printing messages.
        capture_sources (bool): Retain source text when explicitly enabled.
            Defaults to False.

    Yields:
        _FailedEntry: Event with one-based physical line numbers,
            an optional replacement identifier and source references.
            Correlated entries preserve both original source lines.
    """
    pending = {}
    year = datetime.now().year

    for line_number, line in enumerate(lines, start=1):
        stamp = ISO_TIMESTAMP.match(line) or SYSLOG_TIMESTAMP.match(line)
        process = _SSH_PROCESS.match(line, stamp.end()) if stamp else None
        key = process.groups() if process else None
        message = line[process.end():] if process else ""

        if key is not None and message.startswith(_CONNECTION_END):
            pending.pop(key, None)
            continue

        event = parse_event(line, year)
        if event is None:
            continue

        replaced = None
        sources = (
            (SourceLine(line_number, line.rstrip("\r\n")),)
            if capture_sources and event.kind == "failed"
            else ()
        )
        match = EVENT_PATTERN.match(message) if process else None

        if key is not None and match is not None:
            # Any subsequent authentication entry consumes the prior candidate.
            previous = pending.pop(key, None)
            port_match = _SOURCE_PORT.match(message, match.end())
            port = None
            valid_port = True

            if port_match is not None:
                raw_port = port_match.group(1)
                valid_port = (
                        1 <= len(raw_port) <= 5
                        and raw_port.isascii()
                        and raw_port.isdecimal()
                )
                if valid_port:
                    port = int(raw_port)
                    valid_port = 1 <= port <= 65535

            if (
                    valid_port
                    and message.startswith("Invalid user ")
                    and event.timestamp is not None
            ):
                pending[key] = (line_number, event, port, sources)
            elif (
                    valid_port
                    and previous is not None
                    and message.startswith("Failed password for invalid user ")
                    and event.timestamp is not None
            ):
                prior_line, prior_event, prior_port, prior_sources = previous
                prior_time = prior_event.timestamp
                current_time = event.timestamp

                if (
                        prior_event.ip == event.ip
                        and prior_event.username == event.username
                        and (prior_port is None or port is None or prior_port == port)
                        and (prior_time.utcoffset() is None)
                        == (current_time.utcoffset() is None)
                        and timedelta(0) <= current_time - prior_time
                        <= timedelta(seconds=_INVALID_USER_MATCH_SECONDS)
                ):
                    replaced = prior_line
                    sources = prior_sources + sources
        if event.kind == "failed" and (window_mode or is_failed_login(line)):
            if (
                diagnostics is not None
                and event.timestamp is not None
                and SYSLOG_TIMESTAMP.match(line) is not None
            ):
                diagnostics.assumed_year = year
            yield _FailedEntry(
                line_number=line_number,
                event=event,
                replaced_line_number=replaced,
                sources=sources,
            )


def _most_active_window(
        events: list[LogEvent],
        window_seconds: int,
) -> Optional[WindowSummary]:
    """Select the densest window, preferring the earliest on ties.

    The caller validates duration and timestamp compatibility.
    """
    ordered = sorted(
        (event for event in events if event.timestamp is not None),
        key=lambda event: event.timestamp,
    )
    if not ordered:
        return None

    duration = timedelta(seconds=window_seconds)
    left = 0
    best_left = 0
    best_right = 0
    best_count = 0

    for right, event in enumerate(ordered):
        while event.timestamp - ordered[left].timestamp > duration:
            left += 1

        count = right - left + 1
        if count > best_count:
            best_left = left
            best_right = right
            best_count = count

    selected = ordered[best_left:best_right + 1]
    return WindowSummary(
        start=selected[0].timestamp,
        end=selected[-1].timestamp,
        attempts=best_count,
        users=dict(Counter(event.username for event in selected)),
    )


def analyze_log(
        log_path: str,
        threshold: int = 5,
        *,
        window_seconds: Optional[int] = None,
        diagnostics: Optional[AnalysisDiagnostics] = None,
        ip_filter: Optional[set[str]] = None,
        evidence_limit: Optional[int] = 0,
) -> list[IPSummary]:
    """
    Return global context for IPs meeting the detection threshold.

    Correlated entries count once, using the password-failure event.
    Events without timestamps contribute to global counts only.
    Window mode selects the densest interval, preferring the earliest
    on ties, without changing the detection threshold.

    Args:
        log_path (str): Path to the UTF-8 log file.
        threshold (int): Minimum failed-attempt count.
        window_seconds (Optional[int]): Detection-window duration.
        diagnostics (Optional[AnalysisDiagnostics]): Optional metadata
            destination, reset for each analysis.
        ip_filter (Optional[set[str]]): Addresses to include. None includes
            all addresses; an empty set selects none. Threshold and window
            conditions still apply.
        evidence_limit (Optional[int]): Maximum evidence attempts per IP.
            Zero disables capture, a positive value limits the sample,
            and None includes all attempts in the selected scope.

    Returns:
        list[IPSummary]: Context for IPs meeting the detection threshold.

    Raises:
        ValueError: For invalid parameters or mixed timestamp awareness
            in window mode.
        OSError: If the log cannot be opened or read.
        UnicodeDecodeError: If the log is not valid UTF-8.
    """
    if threshold <= 0:
        raise ValueError("threshold must be positive")

    if window_seconds is not None and window_seconds <= 0:
        raise ValueError("window_seconds must be positive")

    if evidence_limit is not None and evidence_limit < 0:
        raise ValueError("evidence_limit must be non-negative or None")

    capture_sources = evidence_limit != 0

    if diagnostics is not None:
        diagnostics.assumed_year = None

    events_by_ip = defaultdict(dict)
    sources_by_ip = defaultdict(dict) if capture_sources else None
    with open(log_path, "r", encoding="utf-8") as file:
        for entry in _iter_failed_entries(
                file,
                window_mode=window_seconds is not None,
                diagnostics=diagnostics,
                capture_sources=capture_sources,
        ):
            line_number = entry.line_number
            event = entry.event
            replaced = entry.replaced_line_number
            if ip_filter is not None and event.ip not in ip_filter:
                continue
            events = events_by_ip[event.ip]
            sources = (
                sources_by_ip[event.ip]
                if sources_by_ip is not None
                else None
            )

            if replaced is not None:
                del events[replaced]
                if sources is not None:
                    del sources[replaced]

            events[line_number] = event
            if sources is not None:
                sources[line_number] = entry.sources

    summaries = []
    for ip, entries in events_by_ip.items():
        events = list(entries.values())
        timestamps = [
            event.timestamp
            for event in events
            if event.timestamp is not None
        ]

        awareness = {
            timestamp.utcoffset() is not None
            for timestamp in timestamps
        }
        mixed = len(awareness) > 1
        window = None

        if window_seconds is None:
            if len(events) < threshold:
                continue
        else:
            if mixed:
                raise ValueError(
                    "Cannot mix timezone-aware and naive timestamps"
                )

            window = _most_active_window(events, window_seconds)
            if window is None or window.attempts < threshold:
                continue
        first_seen = None
        last_seen = None
        if timestamps and not mixed:
            first_seen = min(timestamps)
            last_seen = max(timestamps)

        evidence = None
        if capture_sources:
            attempts = []
            scope_total = 0

            for line_number, event in entries.items():
                if window is not None and (
                    event.timestamp is None
                    or not window.start <= event.timestamp <= window.end
                ):
                    continue

                scope_total += 1
                if (
                    evidence_limit is None
                    or len(attempts) < evidence_limit
                ):
                    attempts.append(
                        AttemptEvidence(
                            event=event,
                            sources=sources_by_ip[ip][line_number],
                        )
                    )

            evidence = EvidenceSummary(
                log_path=str(log_path),
                total_attempts=scope_total,
                attempts=tuple(attempts),
            )

        summaries.append(
            IPSummary(
                ip=ip,
                total_attempts=len(events),
                users=dict(Counter(event.username for event in events)),
                first_seen=first_seen,
                last_seen=last_seen,
                timestamps_mixed=mixed,
                window=window,
                evidence=evidence,
            )
        )

    return summaries


def extract_ips_from_log(
        log_path: str,
        threshold: int = 5,
        *,
        window_seconds: Optional[int] = None,
) -> list:
    """
    Extracts IPs whose failed-login occurrences reach the threshold.

    Without a window, counts source IPs from supported failed-password
    and invalid-user events. With a window, counts structured failed
    events with timestamps, grouped by source IP.

    Args:
        log_path (str): Path to the UTF-8 log file.
        threshold (int): Minimum number of failed-login occurrences.
        window_seconds (Optional[int]): Maximum duration of a burst.
            None disables time-window detection.

    Returns:
        list: IPs that reach the threshold.

    Raises:
        ValueError: If detection parameters are invalid or timestamps
            for an IP mix timezone-aware and naive datetimes.
        OSError: If the log file cannot be opened or read.
        UnicodeDecodeError: If the log is not valid UTF-8.
    """
    return [
        summary.ip
        for summary in analyze_log(
            log_path,
            threshold,
            window_seconds=window_seconds,
        )
    ]
