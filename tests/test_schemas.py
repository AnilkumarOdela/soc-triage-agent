"""
tests/test_schemas.py
=====================
Unit tests for soc_agent.schemas (Pydantic v2).

Coverage:
- Valid Alert and TriageReport construction.
- Rejection of invalid source, verdict, severity literals.
- Rejection of confidence outside [0, 1].
- Rejection of MitreTechnique missing 'id'.
- Round-trip: model_dump_json() → model_validate_json().
"""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from soc_agent.schemas import Alert, MitreTechnique, TriageReport


# ── Fixtures ──────────────────────────────────────────────────────────────────


def valid_alert_data() -> dict:
    return {
        "id": "alert-001",
        "timestamp": "2024-06-01T12:00:00Z",
        "source": "suricata",
        "source_dataset": "synthetic",
        "host": "web-prod-01.example.com",
        "src_ip": "192.168.1.50",
        "dst_ip": "10.0.0.5",
        "user": "jdoe",
        "event_type": "port_scan",
        "raw": '{"sid":1000001,"msg":"ET SCAN"}',
        "features": {"packet_count": 500, "duration_s": 2.3},
    }


def valid_report_data() -> dict:
    return {
        "alert_id": "alert-001",
        "verdict": "true_positive",
        "severity": "high",
        "confidence": 0.92,
        "mitre_technique": {"id": "T1046", "name": "Network Service Discovery"},
        "reasoning": "High packet rate from single source matches port-scan pattern.",
        "evidence": [{"rule": "ET SCAN", "threshold": 500}],
        "recommended_actions": ["Block src IP at perimeter", "Notify SOC tier-2"],
        "needs_human": False,
    }


# ── Valid construction ────────────────────────────────────────────────────────


def test_valid_alert_construction() -> None:
    alert = Alert(**valid_alert_data())
    assert alert.id == "alert-001"
    assert alert.source == "suricata"
    assert alert.features["packet_count"] == 500


def test_valid_triage_report_construction() -> None:
    report = TriageReport(**valid_report_data())
    assert report.verdict == "true_positive"
    assert report.severity == "high"
    assert report.confidence == pytest.approx(0.92)
    assert report.mitre_technique.id == "T1046"
    assert report.needs_human is False


def test_alert_empty_features_default() -> None:
    data = valid_alert_data()
    del data["features"]
    alert = Alert(**data)
    assert alert.features == {}


def test_report_empty_evidence_default() -> None:
    data = valid_report_data()
    del data["evidence"]
    report = TriageReport(**data)
    assert report.evidence == []


def test_report_allows_none_mitre_technique_for_benign() -> None:
    data = valid_report_data()
    data["verdict"] = "false_positive"
    data["severity"] = "low"
    data["mitre_technique"] = None
    report = TriageReport(**data)
    assert report.mitre_technique is None


def test_report_confidence_boundary_zero() -> None:
    data = valid_report_data()
    data["confidence"] = 0.0
    report = TriageReport(**data)
    assert report.confidence == 0.0


def test_report_confidence_boundary_one() -> None:
    data = valid_report_data()
    data["confidence"] = 1.0
    report = TriageReport(**data)
    assert report.confidence == 1.0


# ── Invalid source ────────────────────────────────────────────────────────────


def test_invalid_alert_source_raises() -> None:
    data = valid_alert_data()
    data["source"] = "syslog"  # not in Literal
    with pytest.raises(ValidationError) as exc_info:
        Alert(**data)
    errors = exc_info.value.errors()
    assert any(e["loc"] == ("source",) for e in errors)


def test_invalid_source_dataset_raises() -> None:
    data = valid_alert_data()
    data["source_dataset"] = "unknown_dataset"
    with pytest.raises(ValidationError) as exc_info:
        Alert(**data)
    errors = exc_info.value.errors()
    assert any(e["loc"] == ("source_dataset",) for e in errors)


def test_missing_source_dataset_raises() -> None:
    data = valid_alert_data()
    del data["source_dataset"]
    with pytest.raises(ValidationError) as exc_info:
        Alert(**data)
    errors = exc_info.value.errors()
    assert any(e["loc"] == ("source_dataset",) for e in errors)


def test_alert_optional_dst_ip_and_user_default_none() -> None:
    data = valid_alert_data()
    del data["dst_ip"]
    del data["user"]
    alert = Alert(**data)
    assert alert.dst_ip is None
    assert alert.user is None


def test_alert_optional_dst_ip_and_user_explicit_none() -> None:
    data = valid_alert_data()
    data["dst_ip"] = None
    data["user"] = None
    alert = Alert(**data)
    assert alert.dst_ip is None
    assert alert.user is None


# ── Invalid verdict ───────────────────────────────────────────────────────────


def test_invalid_verdict_raises() -> None:
    data = valid_report_data()
    data["verdict"] = "benign"  # not in Literal
    with pytest.raises(ValidationError) as exc_info:
        TriageReport(**data)
    errors = exc_info.value.errors()
    assert any(e["loc"] == ("verdict",) for e in errors)


# ── Invalid severity ──────────────────────────────────────────────────────────


def test_invalid_severity_raises() -> None:
    data = valid_report_data()
    data["severity"] = "informational"  # not in Literal
    with pytest.raises(ValidationError) as exc_info:
        TriageReport(**data)
    errors = exc_info.value.errors()
    assert any(e["loc"] == ("severity",) for e in errors)


# ── Invalid confidence ────────────────────────────────────────────────────────


def test_confidence_above_one_raises() -> None:
    data = valid_report_data()
    data["confidence"] = 1.5
    with pytest.raises(ValidationError) as exc_info:
        TriageReport(**data)
    errors = exc_info.value.errors()
    assert any(e["loc"] == ("confidence",) for e in errors)


def test_confidence_below_zero_raises() -> None:
    data = valid_report_data()
    data["confidence"] = -0.1
    with pytest.raises(ValidationError) as exc_info:
        TriageReport(**data)
    errors = exc_info.value.errors()
    assert any(e["loc"] == ("confidence",) for e in errors)


# ── Missing required fields ───────────────────────────────────────────────────


def test_missing_alert_id_raises() -> None:
    data = valid_alert_data()
    del data["id"]
    with pytest.raises(ValidationError):
        Alert(**data)


def test_missing_report_alert_id_raises() -> None:
    data = valid_report_data()
    del data["alert_id"]
    with pytest.raises(ValidationError):
        TriageReport(**data)


# ── Invalid MitreTechnique (missing id) ──────────────────────────────────────


def test_invalid_mitre_technique_missing_id_raises() -> None:
    """MitreTechnique without 'id' must raise ValidationError."""
    data = valid_report_data()
    data["mitre_technique"] = {"name": "Network Service Discovery"}  # 'id' omitted
    with pytest.raises(ValidationError) as exc_info:
        TriageReport(**data)
    errors = exc_info.value.errors()
    # error location should point into mitre_technique.id
    assert any("id" in str(e["loc"]) for e in errors)


def test_invalid_mitre_technique_missing_name_raises() -> None:
    """MitreTechnique without 'name' must raise ValidationError."""
    data = valid_report_data()
    data["mitre_technique"] = {"id": "T1046"}  # 'name' omitted
    with pytest.raises(ValidationError):
        TriageReport(**data)


# ── JSON round-trip ───────────────────────────────────────────────────────────


def test_triage_report_json_round_trip() -> None:
    """model_dump_json() → model_validate_json() must reproduce an equal object."""
    original = TriageReport(**valid_report_data())
    json_str = original.model_dump_json()
    restored = TriageReport.model_validate_json(json_str)
    assert restored == original


def test_alert_json_round_trip() -> None:
    """Alert round-trip through JSON."""
    original = Alert(**valid_alert_data())
    json_str = original.model_dump_json()
    restored = Alert.model_validate_json(json_str)
    assert restored == original


def test_labelled_alert_validation_and_round_trip() -> None:
    """LabelledAlert enforces matching source_dataset and round-trips cleanly."""
    from soc_agent.schemas import LabelledAlert

    alert = Alert(**valid_alert_data())
    labelled = LabelledAlert(
        alert=alert,
        source_dataset="synthetic",
        verdict="true_positive",
        attack_class="ssh_bruteforce",
        mitre_technique_id="T1110",
        label_source="synthetic_generator",
    )
    restored = LabelledAlert.model_validate_json(labelled.model_dump_json())
    assert restored == labelled

    with pytest.raises(ValidationError):
        LabelledAlert(
            alert=alert,
            source_dataset="loghub",  # mismatches alert.source_dataset == "synthetic"
            verdict="true_positive",
        )
