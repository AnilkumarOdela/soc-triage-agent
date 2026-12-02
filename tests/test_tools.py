"""Unit tests for soc_agent.tools (related_events, ip_reputation, attack_lookup)."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from soc_agent.schemas import Alert
from soc_agent.tools import (
    check_ip_reputation,
    lookup_attack_technique,
    query_related_events,
    upsert_alert_events,
)


def _make_alert(
    alert_id: str,
    ts: datetime,
    *,
    src_ip: str = "203.0.113.42",
    source_dataset: str = "synthetic",
    user: str | None = "root",
    host: str = "bastion-01",
    event_type: str = "ssh_failed_login_burst",
) -> Alert:
    return Alert(
        id=alert_id,
        timestamp=ts,
        source="auth_log",
        source_dataset=source_dataset,  # type: ignore[arg-type]
        host=host,
        src_ip=src_ip,
        dst_ip=None,
        user=user,
        event_type=event_type,
        raw="Jan 10 09:00:00 bastion-01 sshd[1]: Failed password",
        features={"failed_count": 5},
    )


def test_related_events_queries_window_and_degrades_gracefully(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "events.sqlite3"
    t0 = datetime(2026, 1, 10, 12, 0, 0, tzinfo=timezone.utc)

    # Missing DB degrades gracefully
    missing = query_related_events("203.0.113.42", t0, db_path=db_path)
    assert missing.status == "unavailable"
    assert missing.events == []

    alerts = [
        _make_alert("a-old", t0 - timedelta(minutes=45)),
        _make_alert("a-in-1", t0 - timedelta(minutes=20), user="admin\x00\x1b"),
        _make_alert("a-in-2", t0 - timedelta(minutes=5), user="oracle"),
        _make_alert("a-self", t0),
        _make_alert("a-other-ip", t0 - timedelta(minutes=3), src_ip="198.51.100.99"),
    ]
    assert upsert_alert_events(db_path, alerts) == 5

    res = query_related_events(
        "203.0.113.42",
        t0,
        window_minutes=30,
        exclude_alert_id="a-self",
        db_path=db_path,
    )
    assert res.status == "ok"
    assert res.total_count == 2
    assert [e.alert_id for e in res.events] == ["a-in-2", "a-in-1"]
    assert res.events[1].user == "admin"

    # Non-matching IP returns empty
    empty_res = query_related_events("192.0.2.1", t0, window_minutes=30, db_path=db_path)
    assert empty_res.status == "empty"
    assert empty_res.total_count == 0

    # Simulated SQLite lock/timeout degrades gracefully
    def broken_connect(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(sqlite3, "connect", broken_connect)
    locked_res = query_related_events("203.0.113.42", t0, db_path=db_path)
    assert locked_res.status == "unavailable"
    assert "locked" in (locked_res.error or "")


def test_related_events_strictly_earlier_and_same_dataset(tmp_path: Path) -> None:
    db_path = tmp_path / "events_scoped.sqlite3"
    t0 = datetime(2026, 1, 10, 12, 0, 0, tzinfo=timezone.utc)

    alerts = [
        _make_alert("syn-earlier", t0 - timedelta(minutes=10), source_dataset="synthetic"),
        _make_alert("syn-same-ts", t0, source_dataset="synthetic"),
        _make_alert("syn-future", t0 + timedelta(minutes=5), source_dataset="synthetic"),
        _make_alert("cicids-earlier", t0 - timedelta(minutes=8), source_dataset="cicids2017"),
        _make_alert("loghub-earlier", t0 - timedelta(minutes=6), source_dataset="loghub"),
    ]
    assert upsert_alert_events(db_path, alerts) == 5

    # Verify table schema stores metadata/features only, never gold label columns
    with sqlite3.connect(str(db_path)) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
    assert not (cols & {"verdict", "attack_class", "mitre_technique_id", "raw", "flow_label_counts"})

    syn_res = query_related_events(
        "203.0.113.42",
        t0,
        source_dataset="synthetic",
        window_minutes=30,
        db_path=db_path,
    )
    assert syn_res.status == "ok"
    assert [e.alert_id for e in syn_res.events] == ["syn-earlier"]

    cicids_res = query_related_events(
        "203.0.113.42",
        t0,
        source_dataset="cicids2017",
        window_minutes=30,
        db_path=db_path,
    )
    assert cicids_res.status == "ok"
    assert [e.alert_id for e in cicids_res.events] == ["cicids-earlier"]


def test_ip_reputation_static_blocklist_and_cache(tmp_path: Path) -> None:
    blocklist = tmp_path / "blocklist.txt"
    blocklist.write_text("# comment\n198.51.100.0/24\n203.0.113.42\n", encoding="utf-8")
    cache_dir = tmp_path / "rep_cache"

    hit = check_ip_reputation(
        "198.51.100.77",
        api_key="",
        blocklist_path=blocklist,
        cache_dir=cache_dir,
    )
    assert hit.status == "ok"
    assert hit.source == "static_blocklist"
    assert hit.is_malicious is True
    assert hit.abuse_confidence_score == 100
    assert hit.cached is False

    # IP absent from existing blocklist (with no API key) returns "no_signal", not "ok"
    absent = check_ip_reputation(
        "64.4.54.254",
        api_key="",
        blocklist_path=blocklist,
        cache_dir=cache_dir,
    )
    assert absent.status == "no_signal"
    assert absent.is_malicious is None

    # Private/RFC1918 IP returns "no_signal" even when an API key is configured
    priv = check_ip_reputation(
        "10.10.2.15",
        api_key="fake-abuse-key",
        blocklist_path=blocklist,
        cache_dir=cache_dir,
    )
    assert priv.status == "no_signal"
    assert priv.source == "none"
    assert priv.is_malicious is None

    # Second call reads from cache even if blocklist is removed
    blocklist.unlink()
    hit_cached = check_ip_reputation(
        "198.51.100.77",
        api_key="",
        blocklist_path=blocklist,
        cache_dir=cache_dir,
    )
    assert hit_cached.status == "ok"
    assert hit_cached.cached is True
    assert hit_cached.is_malicious is True

    # Missing blocklist degrades gracefully
    miss = check_ip_reputation(
        "192.0.2.10",
        api_key="",
        blocklist_path=blocklist,
        cache_dir=cache_dir,
    )
    assert miss.status == "unavailable"


def test_ip_reputation_abuseipdb_mock_cache_and_timeout_degradation(tmp_path: Path) -> None:
    cache_dir = tmp_path / "rep_cache"
    http_calls = 0

    def ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        assert request.headers["Key"] == "fake-abuse-key"
        return httpx.Response(
            200,
            json={
                "data": {
                    "abuseConfidenceScore": 87,
                    "totalReports": 14,
                    "countryCode": "US",
                    "usageType": "Data Center/Web Hosting/Transit",
                    "isp": "Example Hosting",
                }
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(ok_handler))
    res1 = check_ip_reputation(
        "203.0.113.55",
        api_key="fake-abuse-key",
        cache_dir=cache_dir,
        http_client=client,
    )
    assert res1.status == "ok"
    assert res1.source == "abuseipdb"
    assert res1.is_malicious is True
    assert res1.abuse_confidence_score == 87
    assert res1.total_reports == 14
    assert res1.cached is False
    assert http_calls == 1

    # Cached call makes no HTTP request
    res2 = check_ip_reputation(
        "203.0.113.55",
        api_key="fake-abuse-key",
        cache_dir=cache_dir,
        http_client=client,
    )
    assert res2.cached is True
    assert res2.abuse_confidence_score == 87
    assert http_calls == 1

    # Timeout degrades gracefully without raising and is not cached
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    timeout_client = httpx.Client(transport=httpx.MockTransport(timeout_handler))
    timed_out = check_ip_reputation(
        "192.0.2.99",
        api_key="fake-abuse-key",
        cache_dir=cache_dir,
        http_client=timeout_client,
    )
    assert timed_out.status == "unavailable"
    assert timed_out.source == "abuseipdb"
    assert "timed out" in (timed_out.error or "")

    # Invalid IP also degrades gracefully
    invalid = check_ip_reputation("not-an-ip", api_key="fake-abuse-key", cache_dir=cache_dir)
    assert invalid.status == "unavailable"


def test_attack_lookup_returns_name_description_and_handles_missing(tmp_path: Path) -> None:
    fixture_stix = Path(__file__).parent / "fixtures" / "attack_subset.json"
    res = lookup_attack_technique("t1110", stix_path=fixture_stix, max_description_chars=120)
    assert res.status == "ok"
    assert res.technique_id == "T1110"
    assert res.name == "Brute Force"
    assert res.short_description is not None and len(res.short_description) <= 120

    not_found = lookup_attack_technique("T9999", stix_path=fixture_stix)
    assert not_found.status == "not_found"

    unavailable = lookup_attack_technique("T1110", stix_path=tmp_path / "missing.json")
    assert unavailable.status == "unavailable"
