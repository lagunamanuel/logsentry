from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import pytest
from logsentry.parser import (
    LogEvent,
    analyze_log,
    extract_ips_from_log,
    has_burst,
    is_failed_login,
    is_public_ip,
    parse_event,
    parse_timestamp,
    parse_events,

)


def test_extract_ips_above_threshold(tmp_path):
    """IPs occurring at or above the threshold should be flagged as suspicious."""
    log_file = tmp_path / "test.log"
    log_file.write_text(
        "Failed password for root from 1.2.3.4\n"
        "Failed password for root from 1.2.3.4\n"
        "Failed password for root from 1.2.3.4\n"
    )
    result = extract_ips_from_log(str(log_file), threshold=2)
    assert result == ["1.2.3.4"]


def test_extract_ips_below_threshold_excluded(tmp_path):
    """IPs occurring fewer times than the threshold should be excluded."""
    log_file = tmp_path / "test.log"
    log_file.write_text("Failed password for root from 5.6.7.8\n")

    result = extract_ips_from_log(str(log_file), threshold=2)

    assert result == []


def test_extract_ips_invalid_octets_ignored(tmp_path):
    """Malformed IPs with octets above 255 should be ignored."""
    log_file = tmp_path / "test.log"
    log_file.write_text(
        "Failed password for root from 999.999.999.999\n"
        "Failed password for root from 999.999.999.999\n"
    )

    result = extract_ips_from_log(str(log_file), threshold=1)

    assert result == []


def test_extract_ips_file_not_found():
    """A missing log must raise rather than look like an empty scan."""
    with patch("builtins.open", side_effect=FileNotFoundError("missing log")):
        with pytest.raises(FileNotFoundError):
            extract_ips_from_log("nonexistent.log", threshold=1)


def test_is_failed_login_failed_password():
    """A 'Failed password' line should be recognised as a failed login."""
    assert is_failed_login("sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2")


def test_is_failed_login_invalid_user():
    """An 'Invalid user' line should be recognised as a failed login."""
    assert is_failed_login("sshd[1]: Invalid user admin from 1.2.3.4 port 22")


def test_is_failed_login_accepted_login_is_not_failed():
    """A successful login must not be flagged, even though it contains an IP."""
    assert not is_failed_login("sshd[1]: Accepted password for manuel from 192.168.1.10 port 22 ssh2")


def test_is_failed_login_unrelated_line():
    """Lines containing an IP but unrelated to authentication should be ignored."""
    assert not is_failed_login("kernel: eth0 link up, peer 10.0.0.1")


def test_extract_ips_ignores_successful_logins(tmp_path):
    """IPs that only appear in successful logins must not be flagged, even above the threshold."""
    log_file = tmp_path / "test.log"
    log_file.write_text(
        "sshd: Failed password for root from 1.2.3.4 port 22 ssh2\n" * 3
        + "sshd: Accepted password for manuel from 192.168.1.10 port 22 ssh2\n" * 8
    )
    result = extract_ips_from_log(str(log_file), threshold=3)
    assert result == ["1.2.3.4"]


def test_is_public_ip_public_address():
    """A globally routable address should be classified as public."""
    assert is_public_ip("8.8.8.8")


def test_is_public_ip_private_ranges():
    """RFC 1918 private ranges should not be classified as public."""
    assert not is_public_ip("192.168.1.10")
    assert not is_public_ip("10.0.0.5")
    assert not is_public_ip("172.16.0.1")


def test_is_public_ip_loopback():
    """The loopback address should not be classified as public."""
    assert not is_public_ip("127.0.0.1")


def test_is_public_ip_reserved_documentation_range():
    """Reserved documentation ranges (TEST-NET) should not be classified as public."""
    assert not is_public_ip("198.51.100.23")


def test_is_public_ip_invalid_string():
    """Strings rejected by ipaddress (e.g. leading zeros) should return False, not raise."""
    assert not is_public_ip("001.2.3.4")


def test_parse_timestamp_syslog_uses_given_year():
    """Syslog timestamps carry no year, so the provided year should be applied."""
    result = parse_timestamp("Jul 20 08:12:01 srv sshd[1]: Failed password", year=2026)
    assert result == datetime(2026, 7, 20, 8, 12, 1)


def test_parse_timestamp_syslog_single_digit_day():
    """Syslog pads single-digit days with an extra space, which should still parse."""
    result = parse_timestamp("Jul  5 08:12:01 srv sshd[1]: x", year=2026)
    assert result == datetime(2026, 7, 5, 8, 12, 1)


def test_parse_timestamp_syslog_defaults_to_current_year():
    """Without an explicit year, syslog timestamps should default to the current year."""
    result = parse_timestamp("Jul 20 08:12:01 srv sshd[1]: x")
    assert result.year == datetime.now().year


def test_parse_timestamp_iso_with_offset():
    """ISO 8601 timestamps with a UTC offset should keep their timezone."""
    result = parse_timestamp("2026-07-20T08:12:01+02:00 srv sshd[1]: x")
    assert result == datetime(2026, 7, 20, 8, 12, 1, tzinfo=timezone(timedelta(hours=2)))


def test_parse_timestamp_iso_zulu():
    """A trailing 'Z' should be interpreted as UTC."""
    result = parse_timestamp("2026-07-20T08:12:01Z srv sshd[1]: x")
    assert result == datetime(2026, 7, 20, 8, 12, 1, tzinfo=timezone.utc)


def test_parse_timestamp_iso_fractional_seconds():
    """Fractional seconds in ISO 8601 timestamps should be preserved."""
    result = parse_timestamp("2026-07-20T08:12:01.123456+02:00 srv sshd[1]: x")
    assert result == datetime(2026, 7, 20, 8, 12, 1, 123456, tzinfo=timezone(timedelta(hours=2)))


def test_parse_timestamp_no_timestamp_returns_none():
    """Lines without a leading timestamp should return None."""
    assert parse_timestamp("sshd[1]: Failed password for root") is None


def test_parse_timestamp_invalid_date_returns_none():
    """Impossible dates (e.g. Feb 30) should return None instead of raising."""
    assert parse_timestamp("Feb 30 08:12:01 srv sshd[1]: x", year=2026) is None


def test_parse_event_failed_password():
    """A failed password should produce an event with its IP, user and timestamp."""
    line = (
        "Jul 20 08:12:01 srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2"
    )

    result = parse_event(line, year=2026)

    assert result == LogEvent(
        ip="1.2.3.4",
        kind="failed",
        username="root",
        timestamp=datetime(2026, 7, 20, 8, 12, 1),
    )


def test_parse_event_failed_password_invalid_user():
    """The 'invalid user' prefix should not become part of the username."""
    line = (
        "Jul 20 08:12:02 srv sshd[1]: "
        "Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"
    )

    result = parse_event(line, year=2026)

    assert result == LogEvent(
        ip="1.2.3.4",
        kind="failed",
        username="admin",
        timestamp=datetime(2026, 7, 20, 8, 12, 2),
    )


def test_parse_event_invalid_user():
    """An 'Invalid user' line should be classified as a failed event."""
    line = (
        "Jul 20 08:12:03 srv sshd[1]: "
        "Invalid user test from 1.2.3.4 port 22"
    )

    result = parse_event(line, year=2026)

    assert result == LogEvent(
        ip="1.2.3.4",
        kind="failed",
        username="test",
        timestamp=datetime(2026, 7, 20, 8, 12, 3),
    )


def test_parse_event_accepted_password():
    """A successful password login should be classified as accepted."""
    line = (
        "Jul 20 08:12:04 srv sshd[1]: "
        "Accepted password for manuel from 192.168.1.10 port 22 ssh2"
    )

    result = parse_event(line, year=2026)

    assert result == LogEvent(
        ip="192.168.1.10",
        kind="accepted",
        username="manuel",
        timestamp=datetime(2026, 7, 20, 8, 12, 4),
    )


def test_parse_event_accepted_publickey():
    """Successful public-key authentication should also be recognised."""
    line = (
        "Jul 20 08:12:05 srv sshd[1]: "
        "Accepted publickey for manuel from 192.168.1.10 port 22 ssh2"
    )

    result = parse_event(line, year=2026)

    assert result == LogEvent(
        ip="192.168.1.10",
        kind="accepted",
        username="manuel",
        timestamp=datetime(2026, 7, 20, 8, 12, 5),
    )


def test_parse_event_unrelated_line_returns_none():
    """Lines unrelated to SSH authentication should not produce events."""
    line = "Jul 20 08:12:06 srv kernel: eth0 link up, peer 1.2.3.4"

    assert parse_event(line, year=2026) is None


def test_parse_event_without_timestamp():
    """An authentication event without a timestamp should still be preserved."""
    line = "sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"

    result = parse_event(line)

    assert result == LogEvent(
        ip="1.2.3.4",
        kind="failed",
        username="root",
        timestamp=None,
    )


def test_parse_event_invalid_ip_returns_none():
    """An authentication line with invalid IPv4 octets should be ignored."""
    line = (
        "Jul 20 08:12:07 srv sshd[1]: "
        "Failed password for root from 999.999.999.999 port 22 ssh2"
    )

    assert parse_event(line, year=2026) is None


def test_parse_events_reads_authentication_events_in_file_order(tmp_path):
    """Failed and accepted events should retain their order and parsed fields."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Jul 20 08:12:02 srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2\n"
        "\n"
        "Jul 20 08:12:03 srv kernel: eth0 link up\n"
        "Jul 20 08:12:01 srv sshd[1]: "
        "Accepted publickey for manuel from 192.168.1.10 port 22 ssh2\n",
        encoding="utf-8",
    )

    result = parse_events(str(log_file), year=2026)

    assert result == [
        LogEvent(
            ip="1.2.3.4",
            kind="failed",
            username="root",
            timestamp=datetime(2026, 7, 20, 8, 12, 2),
        ),
        LogEvent(
            ip="192.168.1.10",
            kind="accepted",
            username="manuel",
            timestamp=datetime(2026, 7, 20, 8, 12, 1),
        ),
    ]


def test_parse_events_preserves_events_without_timestamp(tmp_path):
    """Missing timestamps should not cause authentication events to be discarded."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "sshd[1]: Invalid user admin from 1.2.3.4 port 22\n",
        encoding="utf-8",
    )

    result = parse_events(str(log_file), year=2026)

    assert result == [
        LogEvent(
            ip="1.2.3.4",
            kind="failed",
            username="admin",
            timestamp=None,
        ),
    ]


def test_parse_events_empty_file_returns_empty_list(tmp_path):
    """An empty log should produce no authentication events."""
    log_file = tmp_path / "auth.log"
    log_file.write_text("", encoding="utf-8")

    assert parse_events(str(log_file), year=2026) == []


def test_parse_events_missing_file_raises(tmp_path):
    """A missing log should raise rather than look like an empty log."""
    log_file = tmp_path / "missing.log"

    with pytest.raises(FileNotFoundError):
        parse_events(str(log_file), year=2026)


@pytest.mark.parametrize(
    "offsets, threshold, window_seconds, expected",
    [
        pytest.param([], 3, 60, False, id="empty"),
        pytest.param([0, 10], 3, 60, False, id="below-threshold"),
        pytest.param([0, 20, 40], 3, 60, True, id="within-window"),
        pytest.param([0, 40, 80], 3, 60, False, id="outside-window"),
        pytest.param([0, 30, 60], 3, 60, True, id="exact-boundary"),
        pytest.param(
            [0, 30, 60.000001], 3, 60, False, id="just-outside-boundary",
        ),
        pytest.param(
            [0, 100, 110, 120], 3, 30, True, id="burst-later-in-log",
        ),
        pytest.param([40, 0, 20], 3, 60, True, id="unordered"),
        pytest.param([0, 0, 0], 3, 1, True, id="same-timestamp"),
        pytest.param([0], 1, 60, True, id="threshold-one"),
    ],
)
def test_has_burst_detects_time_windows(
        offsets, threshold, window_seconds, expected,
):
    """Detect bursts across boundary cases without modifying the input."""
    base = datetime(2026, 7, 20, 8, 0, 0)
    timestamps = [base + timedelta(seconds=offset) for offset in offsets]
    original = timestamps.copy()

    assert has_burst(timestamps, threshold, window_seconds) is expected
    assert timestamps == original


@pytest.mark.parametrize(
    "threshold, window_seconds",
    [
        (0, 60),
        (-1, 60),
        (3, 0),
        (3, -1),
    ],
)
def test_has_burst_rejects_non_positive_parameters(threshold, window_seconds):
    """Threshold and window duration must both be positive."""
    with pytest.raises(ValueError):
        has_burst([], threshold, window_seconds)


def test_has_burst_compares_different_timezone_offsets():
    """Aware timestamps should be compared by their actual instant."""
    timestamps = [
        datetime(2026, 7, 20, 8, 0, 0, tzinfo=timezone.utc),
        datetime(
            2026, 7, 20, 10, 0, 30,
            tzinfo=timezone(timedelta(hours=2)),
        ),
    ]

    assert has_burst(timestamps, threshold=2, window_seconds=60)


def test_has_burst_rejects_mixed_timezone_awareness():
    """Naive and aware timestamps cannot be compared without a timezone policy."""
    timestamps = [
        datetime(2026, 7, 20, 8, 0, 0),
        datetime(2026, 7, 20, 8, 0, 30, tzinfo=timezone.utc),
    ]

    with pytest.raises(ValueError, match="timezone-aware and naive"):
        has_burst(timestamps, threshold=2, window_seconds=60)


def test_extract_ips_window_groups_failures_by_ip(tmp_path):
    """Only IPs independently reaching the threshold should be returned."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2\n"
        "2026-07-20T08:00:10 srv sshd[2]: "
        "Failed password for root from 5.6.7.8 port 22 ssh2\n"
        "2026-07-20T08:01:00 srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2\n"
        "2026-07-20T08:00:30 srv sshd[1]: "
        "Failed password for admin from 1.2.3.4 port 22 ssh2\n"
        "2026-07-20T08:00:40 srv sshd[2]: "
        "Failed password for root from 5.6.7.8 port 22 ssh2\n",
        encoding="utf-8",
    )

    result = extract_ips_from_log(
        str(log_file), threshold=3, window_seconds=60,
    )

    assert result == ["1.2.3.4"]


def test_extract_ips_window_ignores_accepted_and_undated_events(tmp_path):
    """Successful logins and failures without timestamps must not form a burst."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2\n"
        "2026-07-20T08:00:10 srv sshd[1]: "
        "Accepted password for root from 1.2.3.4 port 22 ssh2\n"
        "sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n",
        encoding="utf-8",
    )

    assert extract_ips_from_log(
        str(log_file), threshold=2, window_seconds=60,
    ) == []
    assert extract_ips_from_log(str(log_file), threshold=2) == ["1.2.3.4"]


def test_extract_ips_window_excludes_spread_out_failures(tmp_path):
    """Reaching the total threshold is insufficient when failures are too far apart."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2\n"
        "2026-07-20T08:02:00 srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2\n"
        "2026-07-20T08:04:00 srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2\n",
        encoding="utf-8",
    )

    assert extract_ips_from_log(
        str(log_file), threshold=3, window_seconds=60,
    ) == []
    assert extract_ips_from_log(str(log_file), threshold=3) == ["1.2.3.4"]


@pytest.mark.parametrize(
    "threshold, window_seconds",
    [
        (0, 60),
        (-1, 60),
        (3, 0),
        (3, -1),
    ],
)
def test_extract_ips_window_rejects_invalid_parameters(
        tmp_path, threshold, window_seconds,
):
    """Window parameters must be validated even when the log is empty."""
    log_file = tmp_path / "auth.log"
    log_file.write_text("", encoding="utf-8")

    with pytest.raises(ValueError):
        extract_ips_from_log(
            str(log_file),
            threshold=threshold,
            window_seconds=window_seconds,
        )


def test_extract_ips_window_rejects_mixed_timezone_awareness(tmp_path):
    """Timezone ambiguity for the same IP must not be silently resolved."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2\n"
        "2026-07-20T08:00:30Z srv sshd[1]: "
        "Failed password for root from 1.2.3.4 port 22 ssh2\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="timezone-aware and naive"):
        extract_ips_from_log(
            str(log_file), threshold=2, window_seconds=60,
        )


def test_extract_ips_window_missing_file_raises(tmp_path):
    """Window mode must also propagate missing-file errors."""
    log_file = tmp_path / "missing.log"

    with pytest.raises(FileNotFoundError):
        extract_ips_from_log(
            str(log_file), threshold=3, window_seconds=60,
        )


@pytest.mark.parametrize("window_seconds", [None, 60])
@pytest.mark.parametrize(
    "message, expected",
    [
        (
                "10.0.0.10 sshd[1]: "
                "Failed password for root from 8.8.8.8 port 22 ssh2",
                ["8.8.8.8"],
        ),
        (
                "srv sshd[1]: Invalid user 1.1.1.1 from 8.8.8.8 port 22",
                ["8.8.8.8"],
        ),
        (
                "srv sshd[1]: "
                "Failed password for invalid user 1.1.1.1 "
                "from 8.8.8.8 port 22 ssh2",
                ["8.8.8.8"],
        ),
        (
                "srv app[1]: Failed password while contacting 1.1.1.1",
                [],
        ),
    ],
)
def test_extract_ips_counts_only_authentication_source(
        tmp_path, window_seconds, message, expected,
):
    """Ignore IPs outside the source field of supported authentication events."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        f"Jul 20 08:00:00 {message}\n",
        encoding="utf-8",
    )

    assert extract_ips_from_log(
        str(log_file),
        threshold=1,
        window_seconds=window_seconds,
    ) == expected


@pytest.mark.parametrize("window_seconds", [None, 60])
def test_extract_ips_counts_each_event_once(tmp_path, window_seconds):
    """Repeating the source IP elsewhere in one line must not increase its count."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Jul 20 08:00:00 8.8.8.8 sshd[1]: "
        "Invalid user 8.8.8.8 from 8.8.8.8 port 22\n",
        encoding="utf-8",
    )

    assert extract_ips_from_log(
        str(log_file),
        threshold=2,
        window_seconds=window_seconds,
    ) == []


@pytest.mark.parametrize("window_seconds", [None, 60])
def test_extract_ips_ignores_incomplete_authentication_messages(
        tmp_path, window_seconds,
):
    """A marker and an IP alone should not constitute a supported SSH event."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Jul 20 08:00:00 srv sshd[1]: Failed password from 8.8.8.8\n",
        encoding="utf-8",
    )

    assert extract_ips_from_log(
        str(log_file),
        threshold=1,
        window_seconds=window_seconds,
    ) == []


@pytest.mark.parametrize(
    "source, expected_ip",
    [
        ("8.8.8.8", "8.8.8.8"),
        ("192.168.1.10", "192.168.1.10"),
        ("0.0.0.0", "0.0.0.0"),
        ("255.255.255.255", "255.255.255.255"),
        ("1.2.3.4.5", None),
        ("999.1.2.3.4", None),
        ("8.8.8.8.example", None),
        ("8.8.8.8:22", None),
        ("001.2.3.4", None),
        ("::ffff:8.8.8.8", "8.8.8.8"),
        ("::FFFF:c0a8:10a", "192.168.1.10"),
        ("2001:db8::1", "2001:db8::1"),
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("::1", "::1"),
        ("::192.0.2.1", "::c000:201"),
        ("2001:db8::1/64", None),
        ("[2001:db8::1]:22", None),
        ("fe80::1%eth0", None),
        ("2001::db8::1", None),
        ("::ffff:008.8.8.8", None),
        ("999.999.999.999", None),
    ],
)
def test_parse_event_validates_complete_source_address(source, expected_ip):
    """Validate the complete source token rather than an IPv4 substring."""
    line = f"sshd[1]: Failed password for root from {source} port 22 ssh2"

    event = parse_event(line)

    if expected_ip is None:
        assert event is None
    else:
        assert event is not None
        assert event.ip == expected_ip


@pytest.mark.parametrize("window_seconds", [None, 60])
@pytest.mark.parametrize(
    "source",
    ["1.2.3.4.5", "001.2.3.4", "::ffff:999.8.8.8"],
)
def test_extract_ips_rejects_invalid_source_tokens(
        tmp_path, window_seconds, source,
):
    """Neither detection mode should count malformed or unsupported addresses."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Jul 20 08:00:00 srv sshd[1]: Failed password for root "
        f"from {source} port 22 ssh2\n",
        encoding="utf-8",
    )

    assert extract_ips_from_log(
        str(log_file),
        threshold=1,
        window_seconds=window_seconds,
    ) == []


def test_accepted_ipv6_event_is_normalized():
    event = parse_event("sshd[2]: Accepted publickey for admin from 2001:DB8::A")
    assert event == LogEvent("2001:db8::a", "accepted", "admin", None)


@pytest.mark.parametrize("window_seconds", [None, 60])
def test_equivalent_addresses_share_threshold_in_file_order(tmp_path, window_seconds):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Jul 20 08:00:00 srv sshd[1]: Failed password for root from 2001:0DB8::1\n"
        "Jul 20 08:00:01 srv sshd[2]: Failed password for root from ::ffff:192.168.1.10\n"
        "Jul 20 08:00:02 srv sshd[3]: Failed password for root from 192.168.1.10\n"
        "Jul 20 08:00:03 srv sshd[4]: Failed password for admin from 2001:db8::1\n"
        "Jul 20 08:00:04 srv sshd[5]: Failed password for root from 2001:db8::2\n",
        encoding="utf-8",
    )
    summaries = analyze_log(str(log_file), threshold=2, window_seconds=window_seconds)
    assert [(s.ip, s.total_attempts) for s in summaries] == [
        ("2001:db8::1", 2), ("192.168.1.10", 2),
    ]
    assert summaries[0].users == {"root": 1, "admin": 1}


@pytest.mark.parametrize(
    "first, second",
    [("2001:0DB8::1", "2001:db8::1"), ("::ffff:192.168.1.10", "192.168.1.10")],
)
def test_normalized_pair_keeps_both_original_sources(tmp_path, first, second):
    lines = [
        f"Jul 20 08:00:00 srv sshd[1]: Invalid user admin from {first} port 4321",
        f"Jul 20 08:00:01 srv sshd[1]: Failed password for invalid user admin from {second} port 4321 ssh2",
    ]
    log_file = tmp_path / "auth.log"
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summaries = analyze_log(str(log_file), threshold=1, evidence_limit=None)
    assert len(summaries) == 1
    assert summaries[0].total_attempts == 1
    attempt, = summaries[0].evidence.attempts
    assert attempt.event.ip == second
    assert [(s.line_number, s.text) for s in attempt.sources] == list(enumerate(lines, 1))


@pytest.mark.parametrize(
    "ip",
    ["224.0.0.0", "224.0.0.1", "239.255.255.250", "239.255.255.255"],
)
def test_is_public_ip_excludes_multicast(ip):
    """Multicast addresses must not be eligible for public-IP lookups."""
    assert not is_public_ip(ip)


@pytest.mark.parametrize("threshold", [0, -1])
def test_extract_ips_rejects_invalid_threshold_without_window(threshold):
    """Validate the threshold before attempting to open the log."""
    with patch("builtins.open") as open_log:
        with pytest.raises(ValueError, match="threshold must be positive"):
            extract_ips_from_log("auth.log", threshold=threshold)

    open_log.assert_not_called()


@pytest.mark.parametrize("window_seconds", [None, 60])
def test_extract_ips_counts_invalid_user_pair_once(tmp_path, window_seconds):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Jul 20 08:00:00 srv sshd[123]: Invalid user admin from 192.0.2.10\n"
        "Jul 20 08:00:02 srv sshd[123]: Failed password for invalid user admin "
        "from 192.0.2.10 port 45678 ssh2\n",
        encoding="utf-8",
    )

    assert extract_ips_from_log(
        str(log_file), threshold=2, window_seconds=window_seconds,
    ) == []


@pytest.mark.parametrize(
    "invalid_suffix, intervening, failures, threshold",
    [
        pytest.param("", "", "", 1, id="isolated-invalid-user"),
        pytest.param(
            "",
            "",
            "Jul 20 08:00:02 srv sshd[124]: Failed password for invalid user "
            "admin from 192.0.2.10 port 45678 ssh2\n",
            2,
            id="different-pid",
        ),
        pytest.param(
            " port 45679",
            "",
            "Jul 20 08:00:02 srv sshd[123]: Failed password for invalid user "
            "admin from 192.0.2.10 port 45678 ssh2\n",
            2,
            id="different-port",
        ),
        pytest.param(
            "",
            "",
            "Jul 20 08:00:06 srv sshd[123]: Failed password for invalid user "
            "admin from 192.0.2.10 port 45678 ssh2\n",
            2,
            id="past-five-second-limit",
        ),
        pytest.param(
            "",
            "Jul 20 08:00:01 srv sshd[123]: "
            "Connection closed by 192.0.2.10 port 45678 [preauth]\n",
            "Jul 20 08:00:02 srv sshd[123]: Failed password for invalid user "
            "admin from 192.0.2.10 port 45678 ssh2\n",
            2,
            id="connection-closed",
        ),
        pytest.param(
            "",
            "",
            "Jul 20 08:00:02 srv sshd[123]: Failed password for invalid user "
            "admin from 192.0.2.10 port 45678 ssh2\n"
            "Jul 20 08:00:04 srv sshd[123]: Failed password for invalid user "
            "admin from 192.0.2.10 port 45678 ssh2\n",
            2,
            id="two-password-failures",
        ),
    ],
)
def test_extract_ips_preserves_distinct_failures(
        tmp_path, invalid_suffix, intervening, failures, threshold,
):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Jul 20 08:00:00 srv sshd[123]: "
        f"Invalid user admin from 192.0.2.10{invalid_suffix}\n"
        + intervening
        + failures,
        encoding="utf-8",
    )

    assert extract_ips_from_log(str(log_file), threshold=threshold) == [
        "192.0.2.10",
    ]


def test_extract_ips_uses_password_failure_time_for_correlated_pair(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Jul 20 07:59:57 srv sshd[122]: Failed password for root "
        "from 192.0.2.10 port 45677 ssh2\n"
        "Jul 20 08:00:00 srv sshd[123]: Invalid user admin from 192.0.2.10\n"
        "Jul 20 08:00:02 srv sshd[123]: Failed password for invalid user "
        "admin from 192.0.2.10 port 45678 ssh2\n",
        encoding="utf-8",
    )

    assert extract_ips_from_log(
        str(log_file), threshold=2, window_seconds=3,
    ) == []


def test_extract_ips_preserves_events_with_oversized_port(tmp_path):
    """Invalid port metadata must neither crash nor enable correlation."""
    log_file = tmp_path / "auth.log"
    oversized_port = "9" * 5000
    log_file.write_text(
        "Jul 20 08:00:00 srv sshd[123]: Invalid user admin "
        f"from 192.0.2.10 port {oversized_port}\n"
        "Jul 20 08:00:02 srv sshd[123]: Failed password for invalid user "
        "admin from 192.0.2.10 port 45678 ssh2\n",
        encoding="utf-8",
    )

    assert extract_ips_from_log(str(log_file), threshold=2) == [
        "192.0.2.10",
    ]


def test_analyze_log_summarizes_correlated_attempts(tmp_path):
    """Summaries must describe counted failures, not raw log entries."""
    from logsentry import parser as log_parser

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "2026-07-20T08:00:00 srv sshd[1]: "
        "Failed password for root from 192.0.2.10 port 45677 ssh2\n"
        "2026-07-20T08:00:01 srv sshd[2]: "
        "Invalid user admin from 192.0.2.10\n"
        "2026-07-20T08:00:03 srv sshd[2]: "
        "Failed password for invalid user admin "
        "from 192.0.2.10 port 45678 ssh2\n"
        "2026-07-20T08:00:10 srv sshd[3]: "
        "Failed password for admin from 192.0.2.10 port 45679 ssh2\n"
        "2026-07-20T08:00:20 srv sshd[4]: "
        "Accepted password for root from 192.0.2.10 port 45680 ssh2\n"
        "2026-07-20T08:00:30 srv sshd[5]: "
        "Failed password for guest from 192.0.2.20 port 45681 ssh2\n",
        encoding="utf-8",
    )

    summaries = log_parser.analyze_log(str(log_file), threshold=3)

    assert len(summaries) == 1
    summary = summaries[0]
    assert summary.ip == "192.0.2.10"
    assert summary.total_attempts == 3
    assert summary.users == {"root": 1, "admin": 2}
    assert summary.first_seen == datetime(2026, 7, 20, 8, 0, 0)
    assert summary.last_seen == datetime(2026, 7, 20, 8, 0, 10)
    assert summary.window is None


@pytest.mark.parametrize(
    "root_prefix, admin_prefix, expected_time, mixed",
    [
        pytest.param("", "", None, False, id="no-timestamps"),
        pytest.param(
            "2026-07-20T08:00:00Z ",
            "2026-07-20T08:00:05 ",
            None,
            True,
            id="mixed-timezones",
        ),
        pytest.param(
            "",
            "2026-07-20T08:00:05 ",
            datetime(2026, 7, 20, 8, 0, 5),
            False,
            id="one-timestamp",
        ),
    ],
)
def test_analyze_log_handles_incomplete_dates(
        tmp_path, root_prefix, admin_prefix, expected_time, mixed,
):
    from logsentry import parser as log_parser

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        f"{root_prefix}srv sshd[1]: Failed password for root "
        "from 192.0.2.10 port 45677 ssh2\n"
        f"{admin_prefix}srv sshd[2]: Failed password for admin "
        "from 192.0.2.10 port 45678 ssh2\n",
        encoding="utf-8",
    )

    summaries = log_parser.analyze_log(str(log_file), threshold=2)

    assert len(summaries) == 1
    summary = summaries[0]
    assert summary.total_attempts == 2
    assert summary.users == {"root": 1, "admin": 1}
    assert summary.first_seen == expected_time
    assert summary.last_seen == expected_time
    assert summary.timestamps_mixed is mixed


def test_analyze_log_reports_most_active_window(tmp_path):
    """Select the densest window, preserving separate global context."""
    from logsentry import parser as log_parser

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "2026-07-20T08:11:00 srv sshd[5]: Failed password for admin "
        "from 192.0.2.10 port 45005 ssh2\n"
        "2026-07-20T08:00:00 srv sshd[1]: Failed password for root "
        "from 192.0.2.10 port 45001 ssh2\n"
        "2026-07-20T08:10:30 srv sshd[4]: Failed password for guest "
        "from 192.0.2.10 port 45004 ssh2\n"
        "2026-07-20T08:00:10 srv sshd[2]: Failed password for root "
        "from 192.0.2.10 port 45002 ssh2\n"
        "2026-07-20T08:10:00 srv sshd[3]: Failed password for admin "
        "from 192.0.2.10 port 45003 ssh2\n"
        "srv sshd[6]: Failed password for root "
        "from 192.0.2.10 port 45006 ssh2\n",
        encoding="utf-8",
    )

    summaries = log_parser.analyze_log(
        str(log_file), threshold=2, window_seconds=60,
    )

    assert len(summaries) == 1
    summary = summaries[0]
    assert summary.total_attempts == 6
    assert summary.users == {"root": 3, "admin": 2, "guest": 1}
    assert summary.first_seen == datetime(2026, 7, 20, 8, 0, 0)
    assert summary.last_seen == datetime(2026, 7, 20, 8, 11, 0)

    assert summary.window is not None
    assert summary.window.start == datetime(2026, 7, 20, 8, 10, 0)
    assert summary.window.end == datetime(2026, 7, 20, 8, 11, 0)
    assert summary.window.attempts == 3
    assert summary.window.users == {"admin": 2, "guest": 1}


def test_analyze_log_prefers_earliest_window_after_correlation(tmp_path):
    from logsentry import parser as log_parser

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "2026-07-20T08:10:00 srv sshd[3]: Failed password for guest "
        "from 192.0.2.10 port 45003 ssh2\n"
        "2026-07-20T08:10:10 srv sshd[4]: Failed password for guest "
        "from 192.0.2.10 port 45004 ssh2\n"
        "2026-07-20T08:00:00 srv sshd[1]: Invalid user admin "
        "from 192.0.2.10\n"
        "2026-07-20T08:00:02 srv sshd[1]: Failed password for invalid user "
        "admin from 192.0.2.10 port 45001 ssh2\n"
        "2026-07-20T08:00:04 srv sshd[2]: Failed password for root "
        "from 192.0.2.10 port 45002 ssh2\n",
        encoding="utf-8",
    )

    summaries = log_parser.analyze_log(
        str(log_file), threshold=2, window_seconds=10,
    )

    assert len(summaries) == 1
    summary = summaries[0]
    assert summary.total_attempts == 4
    assert summary.window is not None
    assert summary.window.start == datetime(2026, 7, 20, 8, 0, 2)
    assert summary.window.end == datetime(2026, 7, 20, 8, 0, 4)
    assert summary.window.attempts == 2
    assert summary.window.users == {"admin": 1, "root": 1}
