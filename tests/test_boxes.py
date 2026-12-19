from datetime import datetime
import re

import pytest

from logsentry.boxes import render_ip_context, render_lookup_context
from logsentry.parser import IPSummary, WindowSummary


def test_render_ip_context_separates_global_and_window_data():
    summary = IPSummary(
        ip="8.8.8.8",
        total_attempts=4,
        users={"root": 3, "admin": 1},
        first_seen=datetime(2026, 7, 20, 8, 0),
        last_seen=datetime(2026, 7, 20, 8, 10),
        window=WindowSummary(
            start=datetime(2026, 7, 20, 8, 0),
            end=datetime(2026, 7, 20, 8, 0, 10),
            attempts=3,
            users={"root": 2, "admin": 1},
        ),
    )

    output = render_ip_context(summary, width=72, use_unicode=False)

    assert "[IP] 8.8.8.8" in output
    assert "Global attempts" in output
    assert "root (3)" in output
    assert "admin (1)" in output
    assert "2026-07-20 08:10:00" in output
    assert "Window attempts" in output
    assert "root (2)" in output
    assert "2026-07-20 08:00:10" in output
    assert output.index("Global attempts") < output.index("Window attempts")

    lines = output.splitlines()
    assert lines[0].startswith("+")
    assert lines[-1].startswith("+")
    assert all(len(line) == 72 for line in lines)
    assert "VirusTotal" not in output
    assert "\x1b" not in output


def test_render_ip_context_wraps_long_usernames_without_terminal_controls():
    username = "very_long_username_" * 6 + "\x1b[31m"
    summary = IPSummary(
        ip="8.8.8.8",
        total_attempts=1,
        users={username: 1},
        first_seen=None,
        last_seen=None,
    )

    output = render_ip_context(summary, width=60, use_unicode=False)

    assert all(len(line) == 60 for line in output.splitlines())
    assert "\x1b" not in output

    # Remove borders, padding and wrapping to check nothing was truncated.
    content = "".join(
        line[2:-2].replace(" ", "")
        for line in output.splitlines()[1:-1]
    )
    assert username.replace("\x1b", "\\u001b") in content
    assert "Window attempts" not in output


def test_render_ip_context_colors_ip_without_changing_box_layout():
    summary = IPSummary(
        ip="8.8.8.8",
        total_attempts=1,
        users={"root": 1},
        first_seen=None,
        last_seen=None,
    )

    plain = render_ip_context(
        summary, width=60, use_unicode=False,
    )
    colored = render_ip_context(
        summary, width=60, use_unicode=False, use_color=True,
    )

    assert "\x1b[33m[IP] 8.8.8.8\x1b[0m" in colored
    assert re.sub(r"\x1b\[[0-9;]*m", "", colored) == plain


@pytest.mark.parametrize("render", [render_ip_context, render_lookup_context])
def test_full_length_ipv6_fits_colored_cli_box(render):
    ip = "2606:4700:abcd:1234:5678:90ab:cdef:1111"
    summary = IPSummary(ip, 1, {"root": 1}, None, None)
    output = render(summary, width=72, use_unicode=True, use_color=True)
    lines = output.splitlines()

    assert f"\x1b[33m[IP] {ip}\x1b[0m" in lines[0]
    assert output.count(ip) == 1
    assert lines[0].startswith("┌") and lines[0].endswith("┐")
    assert all(len(re.sub(r"\x1b\[[0-9;]*m", "", line)) == 72 for line in lines)


@pytest.mark.parametrize("render", [render_ip_context, render_lookup_context])
def test_narrow_ascii_box_wraps_ipv6_without_truncating(render):
    ip = "2606:4700:abcd:1234:5678:90ab:cdef:1111"
    summary = IPSummary(ip, 1, {"root": 1}, None, None)
    output = render(summary, width=40, use_unicode=False)
    lines = output.splitlines()

    assert output.isascii() and "\x1b" not in output
    assert all(len(line) == 40 for line in lines)
    content = "".join(line[2:-2].strip() for line in lines[1:-1])
    assert content.startswith(f"[IP] {ip}")
