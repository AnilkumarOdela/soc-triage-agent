"""
tests/test_alert_builder.py
===========================
Unit tests for soc_agent.ingestion.alert_builder and soc_agent.ingestion.cli.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from soc_agent.ingestion.alert_builder import build_alerts
from soc_agent.ingestion.auth_log import LogEvent, parse_auth_lines
from soc_agent.ingestion.cli import run_cli
from soc_agent.schemas import Alert

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "auth_sample.log"


def _make_event(
    offset_seconds: int,
    event_type: str,
    src_ip: str | None = "192.168.56.10",
    user: str | None = "alice",
    port: int | None = 50000,
) -> LogEvent:
    ts = datetime(2026, 11, 25, 10, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=offset_seconds)
    return LogEvent(
        timestamp=ts,
        host="bastion-01",
        pid=100,
        event_type=event_type,  # type: ignore[arg-type]
        user=user,
        src_ip=src_ip,
        port=port,
        raw=f"{ts.isoformat()} bastion-01 sshd[100]: {event_type} {user} {src_ip}",
    )


def test_fixture_end_to_end_scenarios() -> None:
    lines = FIXTURE_PATH.read_text(encoding="utf-8").splitlines()
    events = parse_auth_lines(lines, default_year=2026)
    alerts = build_alerts(events, source_dataset="synthetic")

    # (a) 1 benign alert (192.168.56.10)
    # (b) 1 brute-force alert (192.168.56.20)
    # (c) 0 alerts for clean admin login (192.168.56.30)
    # (d) 3 separate-window alerts for slow attempts over ~20 min (192.168.56.40)
    assert len(alerts) == 5
    assert all(isinstance(a, Alert) for a in alerts)
    assert all(a.source == "auth_log" for a in alerts)
    assert all(a.source_dataset == "synthetic" for a in alerts)
    assert all(a.dst_ip is None for a in alerts)

    by_ip: dict[str, list[Alert]] = {}
    for alert in alerts:
        by_ip.setdefault(alert.src_ip, []).append(alert)

    # (a) Benign mistyped password twice then success
    assert len(by_ip["192.168.56.10"]) == 1
    benign = by_ip["192.168.56.10"][0]
    assert benign.event_type == "ssh_login_after_failures"
    assert benign.features["success_after_failure"] is True
    assert benign.features["failed_count"] == 2
    assert benign.user == "alice"

    # (b) Fast brute force >= 40 failed passwords + max_attempts_exceeded
    assert len(by_ip["192.168.56.20"]) == 1
    brute = by_ip["192.168.56.20"][0]
    assert brute.event_type == "ssh_failed_login_burst"
    assert brute.features["failed_count"] >= 40
    assert brute.features["unique_users"] == 5
    assert brute.features["max_attempts_exceeded"] is True
    assert brute.features["success_after_failure"] is False

    # (c) Clean admin login produces no alert
    assert "192.168.56.30" not in by_ip

    # (d) Slow attempts over 20 minutes fall into 3 separate windows
    slow = by_ip["192.168.56.40"]
    assert len(slow) == 3
    assert all(a.features["failed_count"] == 2 for a in slow)


def test_deterministic_ids_and_ordering_across_runs() -> None:
    lines = FIXTURE_PATH.read_text(encoding="utf-8").splitlines()
    events_1 = parse_auth_lines(lines, default_year=2026)
    events_2 = parse_auth_lines(lines, default_year=2026)

    alerts_1 = build_alerts(events_1, source_dataset="loghub")
    alerts_2 = build_alerts(events_2, source_dataset="loghub")

    assert [a.id for a in alerts_1] == [a.id for a in alerts_2]
    assert [a.model_dump() for a in alerts_1] == [a.model_dump() for a in alerts_2]
    assert all(a.timestamp.isoformat() == a.features["first_seen"] for a in alerts_1)


def test_counts_and_max_attempts_rules() -> None:
    # failed_count counts ssh_failed_login only; invalid_user_count counts ssh_invalid_user only;
    # ssh_max_attempts sets max_attempts_exceeded without incrementing failed_count.
    events = [
        _make_event(0, "ssh_invalid_user", user="ghost1", port=40001),
        _make_event(1, "ssh_invalid_user", user="ghost2", port=40002),
        _make_event(2, "ssh_failed_login", user="ghost1", port=40003),
        _make_event(3, "ssh_max_attempts", user="ghost1", port=40003),
    ]
    alerts = build_alerts(events, source_dataset="synthetic", min_failures=2)
    assert len(alerts) == 1
    feats = alerts[0].features
    assert feats["failed_count"] == 1
    assert feats["invalid_user_count"] == 2
    assert feats["max_attempts_exceeded"] is True
    assert feats["distinct_src_ports"] == 3


def test_max_attempts_alone_does_not_trigger_alert() -> None:
    events = [
        _make_event(0, "ssh_max_attempts", user="root"),
        _make_event(5, "ssh_max_attempts", user="root"),
    ]
    assert build_alerts(events, source_dataset="synthetic", min_failures=2) == []


def test_no_double_counting_and_top_usernames_cap() -> None:
    # 7 distinct users with different frequencies inside one window, plus 2 failures in next window
    users = ["u1", "u2", "u3", "u4", "u5", "u6", "u7"]
    events = []
    for idx, uname in enumerate(users):
        events.append(_make_event(idx * 5, "ssh_failed_login", user=uname, port=51000 + idx))
    # Extra hits for u6 and u7 so top_usernames reflects frequency + deterministic tie-breaking
    events.append(_make_event(40, "ssh_failed_login", user="u7", port=51010))
    events.append(_make_event(41, "ssh_failed_login", user="u6", port=51011))
    # Next window (>300s later)
    events.append(_make_event(400, "ssh_failed_login", user="u1", port=51020))
    events.append(_make_event(405, "ssh_failed_login", user="u1", port=51021))

    alerts = build_alerts(events, source_dataset="synthetic")
    assert len(alerts) == 2
    assert alerts[0].features["failed_count"] == 9
    assert alerts[0].features["unique_users"] == 7
    assert len(alerts[0].features["top_usernames"]) == 5
    assert alerts[0].features["top_usernames"][:2] == ["u6", "u7"]
    assert alerts[1].features["failed_count"] == 2


def test_skips_events_with_missing_ip_and_validates_features_keys() -> None:
    events = [
        _make_event(0, "ssh_failed_login", src_ip=None, user="root"),
        _make_event(1, "ssh_failed_login", src_ip=None, user="root"),
        _make_event(10, "ssh_failed_login", src_ip="192.168.56.99", user="alice", port=55555),
        _make_event(20, "ssh_failed_login", src_ip="192.168.56.99", user="alice", port=55556),
    ]
    alerts = build_alerts(events, source_dataset="loghub")
    assert len(alerts) == 1
    expected_keys = {
        "failed_count",
        "unique_users",
        "invalid_user_count",
        "success_after_failure",
        "max_attempts_exceeded",
        "window_seconds",
        "first_seen",
        "last_seen",
        "attempts_per_minute",
        "top_usernames",
        "distinct_src_ports",
    }
    assert expected_keys.issubset(alerts[0].features.keys())


def test_cli_writes_valid_jsonl(tmp_path: Path) -> None:
    out_file = tmp_path / "alerts.jsonl"
    rc = run_cli(
        [
            str(FIXTURE_PATH),
            "--year",
            "2026",
            "--dataset",
            "loghub",
            "--out",
            str(out_file),
        ]
    )
    assert rc == 0
    lines = out_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 5
    restored = [Alert.model_validate_json(line) for line in lines]
    assert all(a.source_dataset == "loghub" for a in restored)
