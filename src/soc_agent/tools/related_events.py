"""
soc_agent.tools.related_events
==============================
SQLite lookup for other alerts/events from the same source IP within a time window.
"""
from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from soc_agent.config import get_settings
from soc_agent.schemas import Alert, SourceDataset

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def _clean_field(value: str | None, max_len: int = 128) -> str | None:
    if value is None:
        return None
    cleaned = _CTRL_RE.sub(" ", value)
    cleaned = " ".join(cleaned.split())
    return cleaned[:max_len] if cleaned else None


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_iso_utc(raw: str) -> datetime | None:
    try:
        text = raw.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        return _ensure_utc(datetime.fromisoformat(text))
    except Exception:
        return None


class RelatedEventSummary(BaseModel):
    """Sanitized summary of a correlated alert/event from SQLite."""

    alert_id: str
    timestamp: str
    source: str
    event_type: str
    host: str
    user: str | None = None


class RelatedEventsResult(BaseModel):
    """Typed output of ``query_related_events``."""

    status: Literal["ok", "empty", "unavailable"]
    src_ip: str
    window_minutes: int = Field(ge=1)
    total_count: int = Field(default=0, ge=0)
    events: list[RelatedEventSummary] = Field(default_factory=list)
    error: str | None = None


def init_events_db(db_path: Path | str) -> Path:
    """Create the ``alerts`` table and ``(src_ip, timestamp)`` index if absent."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(path), timeout=5.0) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                source_dataset TEXT NOT NULL,
                host TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT,
                user TEXT,
                event_type TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_src_ip_ts ON alerts (src_ip, timestamp)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_src_ip_ds_ts ON alerts (src_ip, source_dataset, timestamp)"
        )
        conn.commit()
    return path


def upsert_alert_events(db_path: Path | str, alerts: Iterable[Alert]) -> int:
    """Insert or replace ``Alert`` metadata rows in SQLite for ``related_events`` queries."""
    path = init_events_db(db_path)
    rows = [
        (
            alert.id,
            _ensure_utc(alert.timestamp).isoformat(),
            alert.source,
            alert.source_dataset,
            alert.host,
            alert.src_ip,
            alert.dst_ip,
            alert.user,
            alert.event_type,
        )
        for alert in alerts
    ]
    if not rows:
        return 0
    with sqlite3.connect(str(path), timeout=5.0) as conn:
        conn.executemany(
            """
            INSERT INTO alerts
                (id, timestamp, source, source_dataset, host, src_ip, dst_ip, user, event_type)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                timestamp = excluded.timestamp,
                source = excluded.source,
                source_dataset = excluded.source_dataset,
                host = excluded.host,
                src_ip = excluded.src_ip,
                dst_ip = excluded.dst_ip,
                user = excluded.user,
                event_type = excluded.event_type
            """,
            rows,
        )
        conn.commit()
    return len(rows)


def query_related_events(
    src_ip: str,
    reference_time: datetime,
    *,
    source_dataset: SourceDataset | str | None = None,
    window_minutes: int = 30,
    lookahead_minutes: int = 0,
    exclude_alert_id: str | None = None,
    db_path: Path | str | None = None,
    limit: int = 20,
    timeout_seconds: float = 2.0,
) -> RelatedEventsResult:
    """
    Query SQLite for earlier alerts/events from ``src_ip`` (optionally scoped to
    ``source_dataset``) within ``[t - window_minutes, t)`` when ``lookahead_minutes <= 0``.

    Degrades gracefully to ``status="unavailable"`` on missing DB or SQLite timeout/errors.
    """
    safe_ip = _clean_field(src_ip, max_len=64) or ""
    safe_dataset = _clean_field(str(source_dataset), max_len=32) if source_dataset is not None else None
    effective_window = max(1, int(window_minutes))
    resolved_db = Path(db_path) if db_path is not None else get_settings().events_db_path

    if not safe_ip:
        return RelatedEventsResult(
            status="unavailable",
            src_ip="",
            window_minutes=effective_window,
            error="src_ip is empty",
        )

    if not resolved_db.exists():
        return RelatedEventsResult(
            status="unavailable",
            src_ip=safe_ip,
            window_minutes=effective_window,
            error=f"events database not found: {resolved_db}",
        )

    ref_utc = _ensure_utc(reference_time)
    start_utc = ref_utc - timedelta(minutes=effective_window)
    effective_lookahead = max(0, int(lookahead_minutes))
    end_utc = ref_utc + timedelta(minutes=effective_lookahead)

    try:
        conn = sqlite3.connect(str(resolved_db), timeout=timeout_seconds)
        try:
            conn.row_factory = sqlite3.Row
            if safe_dataset:
                rows = conn.execute(
                    """
                    SELECT id, timestamp, source, event_type, host, user
                    FROM alerts
                    WHERE src_ip = ? AND source_dataset = ?
                    ORDER BY timestamp DESC
                    """,
                    (safe_ip, safe_dataset),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, timestamp, source, event_type, host, user
                    FROM alerts
                    WHERE src_ip = ?
                    ORDER BY timestamp DESC
                    """,
                    (safe_ip,),
                ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return RelatedEventsResult(
            status="unavailable",
            src_ip=safe_ip,
            window_minutes=effective_window,
            error=f"sqlite error: {exc}",
        )

    matched: list[RelatedEventSummary] = []
    for row in rows:
        row_id = str(row["id"])
        if exclude_alert_id and row_id == exclude_alert_id:
            continue
        ts = _parse_iso_utc(str(row["timestamp"]))
        if ts is None or ts < start_utc:
            continue
        if effective_lookahead == 0:
            if ts >= ref_utc:
                continue
        elif ts > end_utc:
            continue
        matched.append(
            RelatedEventSummary(
                alert_id=row_id,
                timestamp=ts.isoformat(),
                source=_clean_field(str(row["source"]), max_len=32) or "unknown",
                event_type=_clean_field(str(row["event_type"]), max_len=64) or "unknown",
                host=_clean_field(str(row["host"]), max_len=64) or "unknown",
                user=_clean_field(row["user"], max_len=64) if row["user"] is not None else None,
            )
        )

    if not matched:
        return RelatedEventsResult(
            status="empty",
            src_ip=safe_ip,
            window_minutes=effective_window,
            total_count=0,
            events=[],
        )

    return RelatedEventsResult(
        status="ok",
        src_ip=safe_ip,
        window_minutes=effective_window,
        total_count=len(matched),
        events=matched[: max(1, limit)],
    )
