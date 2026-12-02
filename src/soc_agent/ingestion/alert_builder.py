"""
soc_agent.ingestion.alert_builder
=================================
Windowing and aggregation of ``LogEvent`` records into normalized ``Alert`` objects.

Events are grouped by ``src_ip`` and evaluated in deterministic, non-overlapping
triggered windows so no log event is double-counted across alerts.
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta

from soc_agent.ingestion.auth_log import LogEvent
from soc_agent.schemas import Alert, SourceDataset

MAX_ALERT_RAW_LEN = 4096


def _deterministic_alert_id(src_ip: str, window_start: datetime) -> str:
    """Compute a deterministic 24-hex-char ID from ``src_ip`` and ``window_start``."""
    payload = f"{src_ip}|{window_start.isoformat()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def _pick_host(events: list[LogEvent]) -> str:
    """Pick the most frequent non-empty host in the window deterministically."""
    counts = Counter(e.host for e in events if e.host)
    if not counts:
        return "unknown"
    return min(counts.items(), key=lambda item: (-item[1], item[0]))[0]


def _top_usernames(events: list[LogEvent], limit: int = 5) -> list[str]:
    """Return up to ``limit`` most frequent non-None usernames, deterministically sorted."""
    counts = Counter(e.user for e in events if e.user is not None)
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [name for name, _ in ordered[:limit]]


def _has_success_after_failure(events: list[LogEvent]) -> bool:
    """Return True if an accepted login follows at least one failure in ``events``."""
    seen_failure = False
    for event in events:
        if event.event_type in ("ssh_failed_login", "ssh_invalid_user"):
            seen_failure = True
        elif event.event_type == "ssh_accepted_login" and seen_failure:
            return True
    return False


def _build_window_alert(
    src_ip: str,
    window_events: list[LogEvent],
    source_dataset: SourceDataset,
    window_seconds: int,
    failed_count: int,
    invalid_user_count: int,
    success_after_failure: bool,
    max_attempts_exceeded: bool,
) -> Alert:
    """Construct a single ``Alert`` from a triggered window of events."""
    first_seen = window_events[0].timestamp
    last_seen = window_events[-1].timestamp
    top_users = _top_usernames(window_events, limit=5)
    distinct_users = {e.user for e in window_events if e.user is not None}
    distinct_ports = {e.port for e in window_events if e.port is not None}
    event_type = (
        "ssh_login_after_failures"
        if success_after_failure
        else "ssh_failed_login_burst"
    )
    attempts_per_minute = round(failed_count / (window_seconds / 60.0), 4)

    return Alert(
        id=_deterministic_alert_id(src_ip, first_seen),
        timestamp=first_seen,
        source="auth_log",
        source_dataset=source_dataset,
        host=_pick_host(window_events),
        src_ip=src_ip,
        dst_ip=None,
        user=top_users[0] if top_users else None,
        event_type=event_type,
        raw="\n".join(e.raw for e in window_events)[:MAX_ALERT_RAW_LEN],
        features={
            "failed_count": failed_count,
            "unique_users": len(distinct_users),
            "invalid_user_count": invalid_user_count,
            "success_after_failure": success_after_failure,
            "max_attempts_exceeded": max_attempts_exceeded,
            "window_seconds": window_seconds,
            "first_seen": first_seen.isoformat(),
            "last_seen": last_seen.isoformat(),
            "attempts_per_minute": attempts_per_minute,
            "top_usernames": top_users,
            "distinct_src_ports": len(distinct_ports),
        },
    )


def build_alerts(
    events: Iterable[LogEvent],
    source_dataset: SourceDataset,
    window_seconds: int = 300,
    min_failures: int = 2,
) -> list[Alert]:
    """
    Group ``LogEvent``s by ``src_ip`` in a sliding window and emit ``Alert`` objects.

    Events without a valid ``src_ip`` are skipped. Each window spans
    ``[window_start, window_start + window_seconds]`` and triggers when
    ``failed_count >= min_failures``, ``invalid_user_count >= min_failures``, or
    an accepted login follows a failure in the window. Once triggered, all events
    in the window are consumed to prevent double-counting. ``Alert.timestamp`` is
    set to the window start (``first_seen``).
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    if min_failures < 1:
        raise ValueError("min_failures must be at least 1")

    grouped: dict[str, list[tuple[int, LogEvent]]] = defaultdict(list)
    for idx, event in enumerate(events):
        if event.src_ip is None:
            continue
        grouped[event.src_ip].append((idx, event))

    alerts: list[Alert] = []
    window_delta = timedelta(seconds=window_seconds)

    for src_ip in sorted(grouped):
        ordered = [item[1] for item in sorted(grouped[src_ip], key=lambda item: (item[1].timestamp, item[0]))]
        i = 0
        total = len(ordered)
        while i < total:
            # A standalone accepted login cannot precede a failure of its own, so skip
            # anchoring a window on it to avoid pulling an unrelated prior login into
            # a later failure burst.
            if ordered[i].event_type == "ssh_accepted_login":
                i += 1
                continue

            window_start = ordered[i].timestamp
            window_end = window_start + window_delta
            j = i
            while j < total and ordered[j].timestamp <= window_end:
                j += 1

            window_events = ordered[i:j]
            failed_count = sum(
                1 for e in window_events if e.event_type == "ssh_failed_login"
            )
            invalid_user_count = sum(
                1 for e in window_events if e.event_type == "ssh_invalid_user"
            )
            max_attempts_exceeded = any(
                e.event_type == "ssh_max_attempts" for e in window_events
            )
            success_after_failure = _has_success_after_failure(window_events)

            if (
                failed_count >= min_failures
                or invalid_user_count >= min_failures
                or success_after_failure
            ):
                alerts.append(
                    _build_window_alert(
                        src_ip=src_ip,
                        window_events=window_events,
                        source_dataset=source_dataset,
                        window_seconds=window_seconds,
                        failed_count=failed_count,
                        invalid_user_count=invalid_user_count,
                        success_after_failure=success_after_failure,
                        max_attempts_exceeded=max_attempts_exceeded,
                    )
                )
                i = j
            else:
                i += 1

    alerts.sort(key=lambda a: (a.timestamp, a.src_ip, a.id))
    return alerts
