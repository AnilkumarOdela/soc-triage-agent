"""
soc_agent.baselines.features
============================
Leak-free, identifier-free feature extraction for baseline classifiers.

Security & anti-leakage contract:
- NEVER reads ``src_ip``, ``dst_ip``, ``host``, ``user``, ``raw``, ``id``,
  ``timestamp``, or ``source_dataset``.
- NEVER reads ``flow_label_counts``, ``attack_flow_ratio``, ``source_file``,
  ``scenario_tag``, ``top_usernames``, ``first_seen``, or ``last_seen``.
- Extracts only an explicit allowlist of numeric, boolean, and sensor/event-type
  telemetry features from ``Alert``.
"""
from __future__ import annotations

import math
from typing import Any

import pandas as pd

from soc_agent.schemas import Alert

FORBIDDEN_ALERT_FIELDS: frozenset[str] = frozenset(
    {
        "id",
        "timestamp",
        "source_dataset",
        "host",
        "src_ip",
        "dst_ip",
        "user",
        "raw",
    }
)

FORBIDDEN_FEATURE_KEYS: frozenset[str] = frozenset(
    {
        "flow_label_counts",
        "attack_flow_ratio",
        "source_file",
        "scenario_tag",
        "top_usernames",
        "first_seen",
        "last_seen",
    }
)

CATEGORICAL_FEATURES: tuple[str, ...] = (
    "source",
    "event_type",
)

NUMERIC_FEATURES: tuple[str, ...] = (
    "is_auth_log",
    "is_netflow",
    "window_seconds",
    # Auth-log telemetry (counts/booleans only, no usernames)
    "failed_count",
    "unique_users",
    "invalid_user_count",
    "invalid_user_ratio",
    "success_after_failure",
    "max_attempts_exceeded",
    "attempts_per_minute",
    "distinct_src_ports",
    # Netflow telemetry (counts/rates/durations/packets/service-port flags)
    "flow_count",
    "distinct_dst_ports",
    "distinct_dst_ips",
    "flow_rate_per_sec",
    "ports_per_ip_ratio",
    "duration_min_us",
    "duration_max_us",
    "duration_mean_us",
    "duration_std_us",
    "negative_duration_count",
    "total_fwd_packets",
    "total_bwd_packets",
    "packets_per_flow",
    "bwd_to_fwd_ratio",
    "top_dst_port_is_ssh",
    "top_dst_port_is_web",
    "top_dst_port_count",
    "has_tcp_protocol",
    "has_udp_protocol",
)

ALL_FEATURE_COLUMNS: tuple[str, ...] = CATEGORICAL_FEATURES + NUMERIC_FEATURES


def _safe_float(features: dict[str, Any], key: str, default: float = 0.0) -> float:
    """Safely coerce a feature value to a finite float."""
    val = features.get(key, default)
    if isinstance(val, bool):
        return float(int(val))
    if isinstance(val, (int, float)):
        fval = float(val)
        return fval if math.isfinite(fval) else default
    return default


def _safe_int_list(features: dict[str, Any], key: str, limit: int = 10) -> list[int]:
    """Safely extract a bounded list of plain integers."""
    raw = features.get(key)
    if not isinstance(raw, list):
        return []
    out: list[int] = []
    for item in raw[:limit]:
        if isinstance(item, int) and not isinstance(item, bool):
            out.append(item)
    return out


def extract_alert_features(alert: Alert) -> dict[str, float | str]:
    """
    Extract an allowlisted dictionary of leak-free features from ``alert``.

    Only ``alert.source``, ``alert.event_type``, and safe numeric/boolean/port/protocol
    entries in ``alert.features`` are accessed.
    """
    raw_features = alert.features or {}

    failed_count = _safe_float(raw_features, "failed_count")
    unique_users = _safe_float(raw_features, "unique_users")
    invalid_user_count = _safe_float(raw_features, "invalid_user_count")
    success_after_failure = 1.0 if bool(raw_features.get("success_after_failure", False)) else 0.0
    max_attempts_exceeded = 1.0 if bool(raw_features.get("max_attempts_exceeded", False)) else 0.0
    attempts_per_minute = _safe_float(raw_features, "attempts_per_minute")
    distinct_src_ports = _safe_float(raw_features, "distinct_src_ports")

    flow_count = _safe_float(raw_features, "flow_count")
    distinct_dst_ports = _safe_float(raw_features, "distinct_dst_ports")
    distinct_dst_ips = _safe_float(raw_features, "distinct_dst_ips")
    flow_rate_per_sec = _safe_float(raw_features, "flow_rate_per_sec")
    duration_min_us = _safe_float(raw_features, "duration_min_us")
    duration_max_us = _safe_float(raw_features, "duration_max_us")
    duration_mean_us = _safe_float(raw_features, "duration_mean_us")
    duration_std_us = _safe_float(raw_features, "duration_std_us")
    negative_duration_count = _safe_float(raw_features, "negative_duration_count")
    total_fwd_packets = _safe_float(raw_features, "total_fwd_packets")
    total_bwd_packets = _safe_float(raw_features, "total_bwd_packets")
    window_seconds = _safe_float(raw_features, "window_seconds")

    top_dst_ports = _safe_int_list(raw_features, "top_dst_ports")
    top_protocols = _safe_int_list(raw_features, "top_protocols")

    invalid_user_ratio = invalid_user_count / max(failed_count, 1.0)
    ports_per_ip_ratio = distinct_dst_ports / max(distinct_dst_ips, 1.0)
    packets_per_flow = (total_fwd_packets + total_bwd_packets) / max(flow_count, 1.0)
    bwd_to_fwd_ratio = total_bwd_packets / max(total_fwd_packets, 1.0)

    return {
        "source": str(alert.source),
        "event_type": str(alert.event_type),
        "is_auth_log": 1.0 if alert.source == "auth_log" else 0.0,
        "is_netflow": 1.0 if alert.source == "netflow" else 0.0,
        "window_seconds": window_seconds,
        "failed_count": failed_count,
        "unique_users": unique_users,
        "invalid_user_count": invalid_user_count,
        "invalid_user_ratio": round(invalid_user_ratio, 6),
        "success_after_failure": success_after_failure,
        "max_attempts_exceeded": max_attempts_exceeded,
        "attempts_per_minute": attempts_per_minute,
        "distinct_src_ports": distinct_src_ports,
        "flow_count": flow_count,
        "distinct_dst_ports": distinct_dst_ports,
        "distinct_dst_ips": distinct_dst_ips,
        "flow_rate_per_sec": flow_rate_per_sec,
        "ports_per_ip_ratio": round(ports_per_ip_ratio, 6),
        "duration_min_us": duration_min_us,
        "duration_max_us": duration_max_us,
        "duration_mean_us": duration_mean_us,
        "duration_std_us": duration_std_us,
        "negative_duration_count": negative_duration_count,
        "total_fwd_packets": total_fwd_packets,
        "total_bwd_packets": total_bwd_packets,
        "packets_per_flow": round(packets_per_flow, 6),
        "bwd_to_fwd_ratio": round(bwd_to_fwd_ratio, 6),
        "top_dst_port_is_ssh": 1.0 if 22 in top_dst_ports else 0.0,
        "top_dst_port_is_web": 1.0 if (80 in top_dst_ports or 443 in top_dst_ports) else 0.0,
        "top_dst_port_count": float(len(top_dst_ports)),
        "has_tcp_protocol": 1.0 if 6 in top_protocols else 0.0,
        "has_udp_protocol": 1.0 if 17 in top_protocols else 0.0,
    }


def alerts_to_dataframe(alerts: list[Alert]) -> pd.DataFrame:
    """Convert a list of ``Alert`` objects into an ordered, leak-free ``DataFrame``."""
    rows = [extract_alert_features(alert) for alert in alerts]
    if not rows:
        return pd.DataFrame(columns=list(ALL_FEATURE_COLUMNS))
    df = pd.DataFrame(rows)
    return df[list(ALL_FEATURE_COLUMNS)]
