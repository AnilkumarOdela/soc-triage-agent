"""Unit tests for CICIDS2017 chunked flow-to-alert conversion."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from soc_agent.ingestion.cicids2017 import (
    convert_cicids_csv,
    parse_cicids_timestamp,
    run_cli,
    sample_cicids_records,
)
from soc_agent.schemas import LabelledAlert


def _write_csv(path: Path, rows: list[str]) -> Path:
    """Write a CICIDS2017-style CSV with leading spaces on headers."""
    header = (
        "Flow ID, Source IP, Source Port, Destination IP, Destination Port, "
        "Protocol, Timestamp, Flow Duration, Total Fwd Packets, Total Backward Packets, Label"
    )
    path.write_text("\n".join([header, *rows]) + "\n", encoding="utf-8")
    return path


def test_parse_cicids_timestamp_formats_and_pm_adjustment() -> None:
    """Supports missing seconds, explicit seconds, and WorkingHours 12h PM adjustment."""
    dt_am = parse_cicids_timestamp("4/7/2017 8:54")
    assert dt_am == datetime(2017, 7, 4, 8, 54, tzinfo=timezone.utc)

    dt_noon = parse_cicids_timestamp("4/7/2017 12:15")
    assert dt_noon == datetime(2017, 7, 4, 12, 15, tzinfo=timezone.utc)

    dt_pm = parse_cicids_timestamp("4/7/2017 2:09", adjust_pm=True)
    assert dt_pm == datetime(2017, 7, 4, 14, 9, tzinfo=timezone.utc)

    dt_no_adj = parse_cicids_timestamp("4/7/2017 2:09", adjust_pm=False)
    assert dt_no_adj == datetime(2017, 7, 4, 2, 9, tzinfo=timezone.utc)

    dt_sec = parse_cicids_timestamp("7/7/2017 13:05:42")
    assert dt_sec == datetime(2017, 7, 7, 13, 5, 42, tzinfo=timezone.utc)

    assert parse_cicids_timestamp("not-a-timestamp") is None


def test_convert_cicids_csv_chunked_window_label_rule_and_traceability(tmp_path: Path) -> None:
    """Streams in chunks, filters ignored labels, applies >=50% rule, keeps flow_label_counts."""
    csv_path = _write_csv(
        tmp_path / "sample.csv",
        [
            # Bucket 1 (172.16.0.1 @ 14:10): 2 SSH-Patator + 1 BENIGN => 66.7% >= 50% -> true_positive T1110
            "f1,172.16.0.1,40001,192.168.10.50,22,6,4/7/2017 2:10,1000,5,4,SSH-Patator",
            "f2,172.16.0.1,40002,192.168.10.50,22,6,4/7/2017 2:10,-5,2,1,SSH-Patator",
            "f3,172.16.0.1,40003,192.168.10.51,443,6,4/7/2017 2:10,3000,3,2,BENIGN",
            # Ignored label (FTP-Patator) must not contaminate Bucket 1 or emit its own alert
            "f4,172.16.0.1,40004,192.168.10.50,21,6,4/7/2017 2:10,500,1,1,FTP-Patator",
            # Bucket 2 (192.168.10.12 @ 14:10): 1 PortScan + 2 BENIGN => 33.3% < 50% -> false_positive
            "f5,192.168.10.12,50001,192.168.10.50,80,6,4/7/2017 2:10,120,1,1,PortScan",
            "f6,192.168.10.12,50002,192.168.10.50,443,6,4/7/2017 2:10,200,2,2,BENIGN",
            "f7,192.168.10.12,50003,192.168.10.51,53,17,4/7/2017 2:10,80,1,1,BENIGN",
            # Bucket 3 (203.0.113.5 @ 14:15): exact 50% boundary (1 PortScan, 1 BENIGN) -> true_positive T1046
            "f8,203.0.113.5,60001,192.168.10.50,22,6,4/7/2017 2:15,50,1,0,PortScan",
            "f9,203.0.113.5,60002,192.168.10.50,80,6,4/7/2017 2:15,150,2,1,BENIGN",
            # Invalid IP row should be skipped cleanly
            "f10,not-an-ip,60003,192.168.10.50,80,6,4/7/2017 2:15,100,1,1,BENIGN",
        ],
    )

    records = convert_cicids_csv(csv_path, chunk_size=2, window_seconds=60, attack_threshold=0.5)
    assert len(records) == 3

    by_ip = {rec.alert.src_ip: rec for rec in records}

    ssh_rec = by_ip["172.16.0.1"]
    assert ssh_rec.source_dataset == "cicids2017"
    assert ssh_rec.verdict == "true_positive"
    assert ssh_rec.attack_class == "ssh_bruteforce"
    assert ssh_rec.mitre_technique_id == "T1110"
    assert ssh_rec.alert.event_type == "netflow_window"
    assert ssh_rec.alert.features["flow_count"] == 3
    assert ssh_rec.alert.features["distinct_dst_ports"] == 2
    assert ssh_rec.alert.features["distinct_dst_ips"] == 2
    assert ssh_rec.alert.features["negative_duration_count"] == 1
    assert ssh_rec.alert.features["duration_min_us"] == 0.0
    assert ssh_rec.alert.features["flow_label_counts"] == {"BENIGN": 1, "SSH-Patator": 2}
    assert ssh_rec.alert.features["attack_flow_ratio"] == pytest.approx(0.6667, abs=1e-4)

    benign_rec = by_ip["192.168.10.12"]
    assert benign_rec.verdict == "false_positive"
    assert benign_rec.attack_class == "benign"
    assert benign_rec.mitre_technique_id is None
    assert benign_rec.alert.features["flow_label_counts"] == {"BENIGN": 2, "PortScan": 1}

    boundary_rec = by_ip["203.0.113.5"]
    assert boundary_rec.verdict == "true_positive"
    assert boundary_rec.attack_class == "port_scan"
    assert boundary_rec.mitre_technique_id == "T1046"


def test_sample_cicids_records_and_cli(tmp_path: Path) -> None:
    """Downsampling is deterministic and CLI writes valid LabelledAlert JSONL."""
    rows = [
        f"fa{i},172.16.0.1,4000{i},192.168.10.50,22,6,4/7/2017 2:{10 + i:02d},100,2,2,SSH-Patator"
        for i in range(6)
    ] + [
        f"fb{i},192.168.10.{10 + i},50000,192.168.10.50,80,6,4/7/2017 9:{10 + i:02d},200,1,1,BENIGN"
        for i in range(10)
    ]
    csv_path = _write_csv(tmp_path / "tue.csv", rows)

    records = convert_cicids_csv(csv_path, chunk_size=4)
    sampled_a = sample_cicids_records(records, max_attack_per_class=3, max_benign=4, seed=99)
    sampled_b = sample_cicids_records(records, max_attack_per_class=3, max_benign=4, seed=99)

    assert [r.alert.id for r in sampled_a] == [r.alert.id for r in sampled_b]
    assert sum(1 for r in sampled_a if r.verdict == "true_positive") == 3
    assert sum(1 for r in sampled_a if r.verdict == "false_positive") == 4

    out_jsonl = tmp_path / "out.jsonl"
    code = run_cli(
        [
            str(csv_path),
            "--out",
            str(out_jsonl),
            "--max-attack-per-class",
            "3",
            "--max-benign",
            "4",
            "--seed",
            "99",
        ]
    )
    assert code == 0
    loaded = [LabelledAlert.model_validate_json(line) for line in out_jsonl.read_text().splitlines()]
    assert len(loaded) == 7
    assert all(rec.source_dataset == "cicids2017" for rec in loaded)
