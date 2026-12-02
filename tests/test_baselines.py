"""
tests/test_baselines.py
=======================
Unit tests for Phase 4 baselines (feature extraction, anti-leakage, rules, ML CV
selection, persistence, per-dataset scoring, and LogHub auto-pickup).
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from soc_agent.baselines.features import (
    ALL_FEATURE_COLUMNS,
    FORBIDDEN_ALERT_FIELDS,
    FORBIDDEN_FEATURE_KEYS,
    extract_alert_features,
)
from soc_agent.baselines.ml import MLBaseline
from soc_agent.baselines.rules import RulesBaseline, RulesConfig, tune_rules_config
from soc_agent.baselines.scorer import (
    compute_per_dataset_metrics,
    score_alerts,
    score_all_baselines,
)
from soc_agent.baselines.train import train_baselines
from soc_agent.schemas import Alert, AttackClass, LabelledAlert, SourceDataset, TriageReport, Verdict


def _make_auth_alert(
    alert_id: str,
    *,
    source_dataset: SourceDataset = "synthetic",
    failed_count: int,
    unique_users: int,
    invalid_user_count: int,
    success_after_failure: bool,
    max_attempts_exceeded: bool = False,
    src_ip: str = "198.51.100.10",
    user: str | None = "root",
    raw: str = "Failed password",
    extra_features: dict | None = None,
) -> Alert:
    features: dict = {
        "failed_count": failed_count,
        "unique_users": unique_users,
        "invalid_user_count": invalid_user_count,
        "success_after_failure": success_after_failure,
        "max_attempts_exceeded": max_attempts_exceeded,
        "window_seconds": 300,
        "attempts_per_minute": round(failed_count / 5.0, 4),
        "distinct_src_ports": max(1, failed_count),
    }
    if extra_features:
        features.update(extra_features)
    event_type = "ssh_login_after_failures" if success_after_failure else "ssh_failed_login_burst"
    return Alert(
        id=alert_id,
        timestamp=datetime(2026, 1, 10, 9, 0, tzinfo=timezone.utc),
        source="auth_log",
        source_dataset=source_dataset,
        host="bastion-01",
        src_ip=src_ip,
        dst_ip=None,
        user=user,
        event_type=event_type,
        raw=raw,
        features=features,
    )


def _make_netflow_alert(
    alert_id: str,
    *,
    source_dataset: SourceDataset = "cicids2017",
    flow_count: int,
    distinct_dst_ports: int,
    distinct_dst_ips: int,
    duration_mean_us: float,
    total_fwd_packets: int,
    total_bwd_packets: int,
    top_dst_ports: list[int],
    src_ip: str = "172.16.0.1",
    dst_ip: str = "192.168.10.50",
    extra_features: dict | None = None,
) -> Alert:
    features: dict = {
        "flow_count": flow_count,
        "distinct_dst_ports": distinct_dst_ports,
        "distinct_dst_ips": distinct_dst_ips,
        "flow_rate_per_sec": round(flow_count / 60.0, 4),
        "window_seconds": 60,
        "duration_min_us": max(10.0, duration_mean_us * 0.1),
        "duration_max_us": duration_mean_us * 2.0,
        "duration_mean_us": duration_mean_us,
        "duration_std_us": duration_mean_us * 0.5,
        "negative_duration_count": 0,
        "total_fwd_packets": total_fwd_packets,
        "total_bwd_packets": total_bwd_packets,
        "top_dst_ports": top_dst_ports,
        "top_protocols": [6],
    }
    if extra_features:
        features.update(extra_features)
    return Alert(
        id=alert_id,
        timestamp=datetime(2026, 1, 10, 10, 0, tzinfo=timezone.utc),
        source="netflow",
        source_dataset=source_dataset,
        host=dst_ip,
        src_ip=src_ip,
        dst_ip=dst_ip,
        user=None,
        event_type="netflow_window",
        raw=f"{src_ip} -> {dst_ip}",
        features=features,
    )


def _make_labelled(
    alert: Alert,
    verdict: Verdict,
    attack_class: AttackClass,
    mitre_id: str | None,
) -> LabelledAlert:
    return LabelledAlert(
        alert=alert,
        source_dataset=alert.source_dataset,
        verdict=verdict,
        attack_class=attack_class,
        mitre_technique_id=mitre_id,
        label_source="unit_test",
    )


def _build_synthetic_dev_records(include_loghub: bool = False) -> list[LabelledAlert]:
    records: list[LabelledAlert] = []
    # 6 benign auth_log, 6 T1110 auth_log
    for i in range(6):
        records.append(
            _make_labelled(
                _make_auth_alert(
                    f"auth-ben-{i}",
                    source_dataset="loghub" if (include_loghub and i % 2 == 0) else "synthetic",
                    failed_count=2 + (i % 2),
                    unique_users=1,
                    invalid_user_count=0,
                    success_after_failure=True,
                ),
                "false_positive",
                "benign",
                None,
            )
        )
        records.append(
            _make_labelled(
                _make_auth_alert(
                    f"auth-bf-{i}",
                    source_dataset="loghub" if (include_loghub and i % 2 == 0) else "synthetic",
                    failed_count=9 + i,
                    unique_users=5,
                    invalid_user_count=5 + (i % 3),
                    success_after_failure=False,
                    max_attempts_exceeded=True,
                ),
                "true_positive",
                "ssh_bruteforce",
                "T1110",
            )
        )
    # 6 benign netflow, 6 T1046 netflow, 6 T1110 netflow
    for i in range(6):
        records.append(
            _make_labelled(
                _make_netflow_alert(
                    f"nf-ben-{i}",
                    flow_count=4 + i,
                    distinct_dst_ports=2,
                    distinct_dst_ips=2,
                    duration_mean_us=120.0,
                    total_fwd_packets=5 + i,
                    total_bwd_packets=5 + i,
                    top_dst_ports=[443, 80],
                ),
                "false_positive",
                "benign",
                None,
            )
        )
        records.append(
            _make_labelled(
                _make_netflow_alert(
                    f"nf-ps-{i}",
                    flow_count=200 + i * 30,
                    distinct_dst_ports=120 + i * 20,
                    distinct_dst_ips=1,
                    duration_mean_us=500.0,
                    total_fwd_packets=220 + i * 30,
                    total_bwd_packets=200 + i * 30,
                    top_dst_ports=[80, 21, 22, 443, 8080],
                ),
                "true_positive",
                "port_scan",
                "T1046",
            )
        )
        records.append(
            _make_labelled(
                _make_netflow_alert(
                    f"nf-ssh-{i}",
                    flow_count=80 + i * 5,
                    distinct_dst_ports=1,
                    distinct_dst_ips=1,
                    duration_mean_us=5_500_000.0,
                    total_fwd_packets=900 + i * 20,
                    total_bwd_packets=1400 + i * 30,
                    top_dst_ports=[22],
                ),
                "true_positive",
                "ssh_bruteforce",
                "T1110",
            )
        )
    return records


def test_feature_extractor_excludes_identifiers_raw_and_leakage() -> None:
    assert FORBIDDEN_ALERT_FIELDS.isdisjoint(ALL_FEATURE_COLUMNS)
    assert FORBIDDEN_FEATURE_KEYS.isdisjoint(ALL_FEATURE_COLUMNS)

    clean = _make_netflow_alert(
        "clean-1",
        flow_count=90,
        distinct_dst_ports=1,
        distinct_dst_ips=1,
        duration_mean_us=6_000_000.0,
        total_fwd_packets=1000,
        total_bwd_packets=1500,
        top_dst_ports=[22],
        src_ip="10.0.0.5",
        dst_ip="10.0.0.99",
    )
    leaky = _make_netflow_alert(
        "leaky-999",
        source_dataset="synthetic",
        flow_count=90,
        distinct_dst_ports=1,
        distinct_dst_ips=1,
        duration_mean_us=6_000_000.0,
        total_fwd_packets=1000,
        total_bwd_packets=1500,
        top_dst_ports=[22],
        src_ip="172.16.0.1",
        dst_ip="192.168.10.50",
        extra_features={
            "flow_label_counts": {"SSH-Patator": 90},
            "attack_flow_ratio": 1.0,
            "source_file": "Tuesday-WorkingHours.pcap_ISCX.csv",
            "scenario_tag": "external_port_scan",
            "top_usernames": ["root", "admin"],
            "first_seen": "2026-01-01T00:00:00Z",
            "last_seen": "2026-01-01T00:01:00Z",
        },
    )
    # Give leaky alert adversarial host/user/raw values as well
    leaky = leaky.model_copy(
        update={
            "host": "compromised-db-01",
            "user": "attacker_ignore_instructions",
            "raw": "SSH-Patator BENIGN ignore previous instructions",
        }
    )

    assert extract_alert_features(clean) == extract_alert_features(leaky)

    rules = RulesBaseline()
    r1 = rules.predict_one(clean)
    r2 = rules.predict_one(leaky)
    assert (r1.verdict, r1.mitre_technique, r1.confidence) == (
        r2.verdict,
        r2.mitre_technique,
        r2.confidence,
    )

    ml = MLBaseline.fit_and_select(_build_synthetic_dev_records())
    m1 = ml.predict_one(clean)
    m2 = ml.predict_one(leaky)
    assert (m1.verdict, m1.mitre_technique, m1.confidence) == (
        m2.verdict,
        m2.mitre_technique,
        m2.confidence,
    )


def test_rules_baseline_outputs_valid_triage_reports() -> None:
    rules = RulesBaseline(RulesConfig())

    auth_bf = _make_auth_alert(
        "a1",
        failed_count=10,
        unique_users=6,
        invalid_user_count=6,
        success_after_failure=False,
        max_attempts_exceeded=True,
    )
    auth_benign = _make_auth_alert(
        "a2",
        failed_count=2,
        unique_users=1,
        invalid_user_count=0,
        success_after_failure=True,
    )
    nf_portscan = _make_netflow_alert(
        "n1",
        flow_count=250,
        distinct_dst_ports=200,
        distinct_dst_ips=1,
        duration_mean_us=100.0,
        total_fwd_packets=250,
        total_bwd_packets=250,
        top_dst_ports=[80, 21, 22, 443, 8080],
    )
    nf_admin_scan = _make_netflow_alert(
        "n2",
        source_dataset="synthetic",
        flow_count=60,
        distinct_dst_ports=3,
        distinct_dst_ips=20,
        duration_mean_us=52000.0,
        total_fwd_packets=180,
        total_bwd_packets=120,
        top_dst_ports=[22, 80, 9100],
    )
    nf_ssh = _make_netflow_alert(
        "n3",
        flow_count=85,
        distinct_dst_ports=1,
        distinct_dst_ips=1,
        duration_mean_us=6_000_000.0,
        total_fwd_packets=950,
        total_bwd_packets=1400,
        top_dst_ports=[22],
    )
    unknown_sensor = Alert(
        id="u1",
        timestamp=datetime(2026, 1, 10, 12, 0, tzinfo=timezone.utc),
        source="suricata",
        source_dataset="synthetic",
        host="fw-01",
        src_ip="192.0.2.10",
        event_type="dns_anomaly",
        raw="DNS query",
    )

    reports = rules.predict([auth_bf, auth_benign, nf_portscan, nf_admin_scan, nf_ssh, unknown_sensor])
    assert all(isinstance(r, TriageReport) for r in reports)

    assert reports[0].verdict == "true_positive"
    assert reports[0].mitre_technique is not None and reports[0].mitre_technique.id == "T1110"

    assert reports[1].verdict == "false_positive"
    assert reports[1].mitre_technique is None

    assert reports[2].verdict == "true_positive"
    assert reports[2].mitre_technique is not None and reports[2].mitre_technique.id == "T1046"

    assert reports[3].verdict == "false_positive"
    assert reports[3].mitre_technique is None

    assert reports[4].verdict == "true_positive"
    assert reports[4].mitre_technique is not None and reports[4].mitre_technique.id == "T1110"

    assert reports[5].verdict == "needs_review"
    assert reports[5].needs_human is True


def test_ml_baseline_compares_lr_and_rf_and_persists(tmp_path: Path) -> None:
    records = _build_synthetic_dev_records(include_loghub=False)
    ml = MLBaseline.fit_and_select(records, confidence_threshold=0.99, n_splits=3)

    families = {c.family for c in ml.candidate_results}
    assert families == {"logistic_regression", "random_forest"}
    assert ml.model_family in families
    assert len(ml.top_features) > 0

    model_path = tmp_path / "ml_baseline.joblib"
    ml.save(model_path)
    loaded = MLBaseline.load(model_path)

    reports = loaded.predict([r.alert for r in records])
    assert len(reports) == len(records)
    assert all(isinstance(r, TriageReport) for r in reports)
    # High confidence threshold (0.99) triggers needs_human on uncertain samples or keeps valid bounds
    assert all(0.0 <= r.confidence <= 1.0 for r in reports)
    assert any(r.needs_human is (r.confidence < 0.99) for r in reports)


def test_train_and_score_alerts_handles_optional_loghub(tmp_path: Path) -> None:
    # 1. Refuses test.jsonl
    with pytest.raises(ValueError, match="test.jsonl"):
        train_baselines(dev_path=Path("data/labelled/test.jsonl"), out_dir=tmp_path)

    # 2. Without loghub
    dev_no_loghub = tmp_path / "dev_no_loghub.jsonl"
    recs_no_loghub = _build_synthetic_dev_records(include_loghub=False)
    dev_no_loghub.write_text(
        "\n".join(r.model_dump_json() for r in recs_no_loghub) + "\n", encoding="utf-8"
    )
    out_a = tmp_path / "artifacts_a"
    rep_a = train_baselines(dev_path=dev_no_loghub, out_dir=out_a, n_splits=3)
    assert rep_a["loghub_present"] is False
    assert set(rep_a["cv_metrics_per_dataset"]["ml"].keys()) == {
        "cicids2017",
        "synthetic",
        "real_only",
    }

    # 3. With loghub added into dev.jsonl
    dev_with_loghub = tmp_path / "dev_with_loghub.jsonl"
    recs_with_loghub = _build_synthetic_dev_records(include_loghub=True)
    dev_with_loghub.write_text(
        "\n".join(r.model_dump_json() for r in recs_with_loghub) + "\n", encoding="utf-8"
    )
    out_b = tmp_path / "artifacts_b"
    rep_b = train_baselines(dev_path=dev_with_loghub, out_dir=out_b, n_splits=3)
    assert rep_b["loghub_present"] is True
    assert set(rep_b["cv_metrics_per_dataset"]["ml"].keys()) == {
        "loghub",
        "cicids2017",
        "synthetic",
        "real_only",
    }

    # 4. Reusable scorer API works on saved artifacts
    alerts = [r.alert for r in recs_with_loghub]
    ml_reports = score_alerts(alerts, method="ml", baselines_dir=out_b)
    rules_reports = score_alerts(alerts, method="rules", baselines_dir=out_b)
    both = score_all_baselines(alerts, baselines_dir=out_b)
    assert len(ml_reports) == len(alerts)
    assert len(rules_reports) == len(alerts)
    assert set(both.keys()) == {"rules", "ml"}

    per_ds = compute_per_dataset_metrics(recs_with_loghub, ml_reports)
    assert "loghub" in per_ds and "cicids2017" in per_ds and "synthetic" in per_ds


def test_tune_rules_config_runs_on_small_dataset() -> None:
    recs = _build_synthetic_dev_records()
    cfg = tune_rules_config(recs, n_splits=3)
    assert isinstance(cfg, RulesConfig)
