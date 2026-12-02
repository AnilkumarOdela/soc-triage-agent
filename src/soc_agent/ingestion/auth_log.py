"""
soc_agent.ingestion.auth_log
============================
Line-by-line parser for OpenSSH ``sshd`` authentication log lines.

Supports classic syslog timestamps (with an explicit ``default_year``) and ISO 8601
timestamps, normalizing all parsed timestamps to timezone-aware UTC datetimes.
All log-derived fields are treated as untrusted data: control characters are
stripped, fields are length-bounded, and IP addresses are validated via ``ipaddress``.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel

MAX_USER_LEN = 64
MAX_RAW_LEN = 512
MAX_HOST_LEN = 255

LogEventType = Literal[
    "ssh_failed_login",
    "ssh_invalid_user",
    "ssh_accepted_login",
    "ssh_preauth_disconnect",
    "ssh_max_attempts",
]


class LogEvent(BaseModel):
    """Normalized OpenSSH authentication log event."""

    timestamp: datetime
    host: str
    pid: int | None = None
    event_type: LogEventType
    user: str | None = None
    src_ip: str | None = None
    port: int | None = None
    raw: str


_MONTH_MAP: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
)

_HEADER_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}T\S+|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))"
    r"\s+(?P<host>\S+)\s+sshd(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.+)$"
)

_EVENT_PATTERNS: tuple[tuple[LogEventType, re.Pattern[str]], ...] = (
    (
        "ssh_failed_login",
        re.compile(
            r"^Failed password for (?:invalid user )?(?P<user>.+?)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)\b"
        ),
    ),
    (
        "ssh_invalid_user",
        re.compile(
            r"^Invalid user (?P<user>.*?)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?\b"
        ),
    ),
    (
        "ssh_accepted_login",
        re.compile(
            r"^Accepted (?:password|publickey) for (?P<user>.+?)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)\b"
        ),
    ),
    (
        "ssh_max_attempts",
        re.compile(
            r"^(?:error:\s+)?maximum authentication attempts exceeded for "
            r"(?:(?:invalid|authenticating) user )?(?P<user>.+?)\s+from\s+(?P<ip>\S+)"
            r"(?:\s+port\s+(?P<port>\d+))?\b"
        ),
    ),
    (
        "ssh_preauth_disconnect",
        re.compile(
            r"^(?:Connection closed by|Disconnected from)\s+"
            r"(?:(?:(?:authenticating|invalid)\s+)?user\s+(?P<user>.+?)\s+)?"
            r"(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?(?:\s+\[preauth\])?\s*$"
        ),
    ),
)


def _strip_control_chars(value: str) -> str:
    """Remove ASCII and Unicode control characters so log text remains inert."""
    return "".join(
        ch
        for ch in value
        if ord(ch) >= 32 and ord(ch) != 127 and not unicodedata.category(ch).startswith("C")
    )


def _sanitize_text(value: str, max_len: int) -> str:
    """Strip control characters and truncate text to ``max_len`` characters."""
    return _strip_control_chars(value)[:max_len]


def _parse_timestamp(ts_str: str, default_year: int) -> datetime | None:
    """Parse an ISO 8601 or classic syslog timestamp into a UTC datetime."""
    if "T" in ts_str:
        try:
            dt = datetime.fromisoformat(ts_str)
        except ValueError:
            return None
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    normalized = " ".join(ts_str.split())
    try:
        dt = datetime.strptime(f"{default_year} {normalized}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc)


def _validate_ip(ip_str: str | None) -> str | None:
    """Validate an IPv4/IPv6 string with ``ipaddress``; return None if invalid."""
    if not ip_str:
        return None
    try:
        return str(ipaddress.ip_address(ip_str))
    except ValueError:
        return None


def _validate_port(port_str: str | None) -> int | None:
    """Parse a TCP/UDP port number within [1, 65535]; return None if invalid."""
    if not port_str:
        return None
    try:
        port = int(port_str)
    except ValueError:
        return None
    return port if 1 <= port <= 65535 else None


def parse_auth_line(line: str, default_year: int | None = None) -> LogEvent | None:
    """
    Parse a single SSH auth log line into a ``LogEvent``.

    Returns ``None`` for blank, non-sshd, or unrecognized/malformed lines and never raises.
    Classic syslog timestamps use ``default_year`` (defaults to the current UTC year)
    and are interpreted as UTC.
    """
    if not isinstance(line, str):
        return None

    clean_line = _strip_control_chars(line.rstrip("\r\n")).strip()
    if not clean_line:
        return None

    header_match = _HEADER_RE.match(clean_line)
    if header_match is None:
        return None

    year = default_year if default_year is not None else datetime.now(timezone.utc).year
    timestamp = _parse_timestamp(header_match.group("ts"), year)
    if timestamp is None:
        return None

    host = _sanitize_text(header_match.group("host"), MAX_HOST_LEN)
    if not host:
        return None

    pid_str = header_match.group("pid")
    pid: int | None = None
    if pid_str is not None:
        try:
            pid = int(pid_str)
        except ValueError:
            pid = None

    msg = header_match.group("msg")
    for event_type, pattern in _EVENT_PATTERNS:
        match = pattern.match(msg)
        if match is None:
            continue

        groups = match.groupdict()
        raw_user = groups.get("user")
        user: str | None = None
        if raw_user is not None:
            cleaned_user = _sanitize_text(raw_user.strip(), MAX_USER_LEN)
            user = cleaned_user if cleaned_user else None

        return LogEvent(
            timestamp=timestamp,
            host=host,
            pid=pid,
            event_type=event_type,
            user=user,
            src_ip=_validate_ip(groups.get("ip")),
            port=_validate_port(groups.get("port")),
            raw=_sanitize_text(clean_line, MAX_RAW_LEN),
        )

    return None


def parse_auth_lines(
    lines: Iterable[str],
    default_year: int | None = None,
    rollover_year: bool = True,
) -> list[LogEvent]:
    """
    Parse an iterable of auth log lines, skipping unrecognized entries.

    When ``rollover_year`` is True, classic syslog timestamps increment the active
    year whenever the month number decreases between consecutive lines (e.g. Dec -> Jan).
    """
    current_year = default_year if default_year is not None else datetime.now(timezone.utc).year
    prev_month: int | None = None
    events: list[LogEvent] = []

    for line in lines:
        if rollover_year and isinstance(line, str):
            clean = _strip_control_chars(line).strip()
            prefix_match = _SYSLOG_PREFIX_RE.match(clean)
            if prefix_match is not None:
                month_num = _MONTH_MAP[prefix_match.group("mon")]
                if prev_month is not None and month_num < prev_month:
                    current_year += 1
                prev_month = month_num

        parsed = parse_auth_line(line, default_year=current_year)
        if parsed is not None:
            events.append(parsed)
    return events
