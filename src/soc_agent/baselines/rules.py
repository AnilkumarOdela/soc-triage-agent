"""
soc_agent.baselines.rules
=========================
Deterministic, feature-threshold baseline that outputs validated ``TriageReport`` objects.

All thresholds live in ``RulesConfig`` (tunable via CV on ``dev.jsonl`` and
persisted as JSON) and operate strictly on leak-free features from
``soc_agent.baselines.features``.
"""
from __future__ import annotations

from collections.abc import Sequence
from itertools import product
from pathlib import Path

from pydantic import BaseModel, Field
from sklearn.metrics import f1_score
from sklearn.model_selection import StratifiedKFold

from soc_agent.baselines.features import extract_alert_features
from soc_agent.schemas import Alert, LabelledAlert, MitreTechnique, Severity, TriageReport, Verdict

TECHNIQUE_CATALOG: dict[str, str] = {
    "T1110": "Brute Force",
    "T1046": "Network Service Discovery",
}


def make_mitre_technique(technique_id: str | None) -> MitreTechnique | None:
    """Build a ``MitreTechnique`` for a predicted ID, or ``None`` for benign."""
    if technique_id is None or technique_id == "NONE":
        return None
    name = TECHNIQUE_CATALOG.get(technique_id, f"MITRE ATT&CK {technique_id}")
    return MitreTechnique(id=technique_id, name=name)


class RulesConfig(BaseModel):
    """Tunable threshold configuration for ``RulesBaseline``."""

    # Auth-log thresholds (T1110 SSH brute force vs benign look-alikes)
    auth_min_failed: int = Field(default=5, ge=1)
    auth_min_invalid_users: int = Field(default=2, ge=1)
    auth_min_unique_users: int = Field(default=3, ge=1)
    auth_high_failed_after_success: int = Field(default=8, ge=1)

    # Netflow port-scan thresholds (T1046)
    netflow_portscan_min_ports: int = Field(default=25, ge=1)
    netflow_portscan_min_ports_per_ip: float = Field(default=4.0, ge=0.1)
    netflow_portscan_min_flows: int = Field(default=20, ge=1)

    # Netflow SSH brute-force thresholds (T1110)
    netflow_ssh_min_flows: int = Field(default=30, ge=1)
    netflow_ssh_max_dst_ips: int = Field(default=3, ge=1)
    netflow_ssh_max_dst_ports: int = Field(default=5, ge=1)
    netflow_ssh_min_packets_per_flow: float = Field(default=10.0, ge=1.0)

    # Routing threshold
    confidence_threshold: float = Field(default=0.60, ge=0.0, le=1.0)

    def save(self, path: Path) -> None:
        """Persist rules configuration to JSON."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.model_dump_json(indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "RulesConfig":
        """Load rules configuration from JSON."""
        return cls.model_validate_json(path.read_text(encoding="utf-8"))


class RulesBaseline:
    """Threshold-based triage baseline outputting ``TriageReport`` objects."""

    def __init__(self, config: RulesConfig | None = None) -> None:
        self.config = config or RulesConfig()

    def predict_one(self, alert: Alert) -> TriageReport:
        """Score a single ``Alert`` and return a validated ``TriageReport``."""
        feats = extract_alert_features(alert)
        cfg = self.config

        if alert.source == "auth_log":
            return self._score_auth_log(alert, feats, cfg)
        if alert.source == "netflow":
            return self._score_netflow(alert, feats, cfg)
        return self._score_generic(alert, feats, cfg)

    def predict(self, alerts: Sequence[Alert]) -> list[TriageReport]:
        """Score a sequence of ``Alert`` objects."""
        return [self.predict_one(alert) for alert in alerts]

    def _score_auth_log(
        self,
        alert: Alert,
        feats: dict[str, float | str],
        cfg: RulesConfig,
    ) -> TriageReport:
        failed = float(feats["failed_count"])
        invalid_users = float(feats["invalid_user_count"])
        unique_users = float(feats["unique_users"])
        success_after_failure = float(feats["success_after_failure"]) == 1.0
        max_attempts_exceeded = float(feats["max_attempts_exceeded"]) == 1.0
        attempts_per_min = float(feats["attempts_per_minute"])

        benign_retry = (
            success_after_failure
            and failed < cfg.auth_high_failed_after_success
            and invalid_users == 0.0
            and unique_users <= 2.0
        )

        is_bruteforce = (
            invalid_users >= cfg.auth_min_invalid_users
            or (unique_users >= cfg.auth_min_unique_users and failed >= 3.0)
            or (max_attempts_exceeded and failed >= 3.0)
            or (failed >= cfg.auth_min_failed and not benign_retry)
            or (success_after_failure and failed >= cfg.auth_high_failed_after_success)
        )

        if is_bruteforce:
            signals = sum(
                [
                    failed >= cfg.auth_min_failed,
                    invalid_users >= cfg.auth_min_invalid_users,
                    unique_users >= cfg.auth_min_unique_users,
                    max_attempts_exceeded,
                ]
            )
            confidence = min(0.95, 0.65 + 0.08 * signals)
            severity: Severity = "high" if (signals >= 2 or success_after_failure) else "medium"
            return TriageReport(
                alert_id=alert.id,
                verdict="true_positive",
                severity=severity,
                confidence=round(confidence, 4),
                mitre_technique=make_mitre_technique("T1110"),
                reasoning=(
                    f"Rules baseline matched SSH brute-force thresholds: failed_count={int(failed)}, "
                    f"invalid_user_count={int(invalid_users)}, unique_users={int(unique_users)}, "
                    f"attempts_per_minute={attempts_per_min:.2f}."
                ),
                evidence=[
                    {
                        "rule": "auth_ssh_bruteforce",
                        "failed_count": int(failed),
                        "invalid_user_count": int(invalid_users),
                        "unique_users": int(unique_users),
                        "success_after_failure": success_after_failure,
                    }
                ],
                recommended_actions=[
                    "Recommended only, not executed: review authentication activity for the source IP.",
                    "Recommended only, not executed: verify account lockouts and SSH key-only enforcement.",
                ],
                needs_human=confidence < cfg.confidence_threshold,
            )

        confidence = 0.85 if benign_retry else 0.72
        if failed == max(1, cfg.auth_min_failed - 1) and not success_after_failure:
            confidence = 0.55

        return TriageReport(
            alert_id=alert.id,
            verdict="false_positive",
            severity="low",
            confidence=round(confidence, 4),
            mitre_technique=None,
            reasoning=(
                f"Rules baseline classified auth_log window as benign: failed_count={int(failed)}, "
                f"invalid_user_count={int(invalid_users)}, success_after_failure={success_after_failure}."
            ),
            evidence=[
                {
                    "rule": "auth_benign_retry",
                    "failed_count": int(failed),
                    "success_after_failure": success_after_failure,
                }
            ],
            recommended_actions=[
                "Recommended only, not executed: close if consistent with expected user or service login.",
            ],
            needs_human=confidence < cfg.confidence_threshold,
        )

    def _score_netflow(
        self,
        alert: Alert,
        feats: dict[str, float | str],
        cfg: RulesConfig,
    ) -> TriageReport:
        flow_count = float(feats["flow_count"])
        dst_ports = float(feats["distinct_dst_ports"])
        dst_ips = float(feats["distinct_dst_ips"])
        ports_per_ip = float(feats["ports_per_ip_ratio"])
        packets_per_flow = float(feats["packets_per_flow"])
        is_ssh_port = float(feats["top_dst_port_is_ssh"]) == 1.0

        is_port_scan = (
            dst_ports >= cfg.netflow_portscan_min_ports
            and ports_per_ip >= cfg.netflow_portscan_min_ports_per_ip
            and flow_count >= cfg.netflow_portscan_min_flows
        )
        is_ssh_bruteforce = (
            is_ssh_port
            and flow_count >= cfg.netflow_ssh_min_flows
            and dst_ips <= cfg.netflow_ssh_max_dst_ips
            and dst_ports <= cfg.netflow_ssh_max_dst_ports
            and packets_per_flow >= cfg.netflow_ssh_min_packets_per_flow
        )

        if is_port_scan and not is_ssh_bruteforce:
            confidence = 0.90 if dst_ports >= max(50, cfg.netflow_portscan_min_ports * 2) else 0.72
            severity: Severity = "high" if dst_ports >= 100 else "medium"
            return TriageReport(
                alert_id=alert.id,
                verdict="true_positive",
                severity=severity,
                confidence=round(confidence, 4),
                mitre_technique=make_mitre_technique("T1046"),
                reasoning=(
                    f"Rules baseline matched netflow port-scan thresholds: distinct_dst_ports={int(dst_ports)}, "
                    f"distinct_dst_ips={int(dst_ips)}, ports_per_ip_ratio={ports_per_ip:.2f}, "
                    f"flow_count={int(flow_count)}."
                ),
                evidence=[
                    {
                        "rule": "netflow_port_scan",
                        "distinct_dst_ports": int(dst_ports),
                        "ports_per_ip_ratio": round(ports_per_ip, 2),
                        "flow_count": int(flow_count),
                    }
                ],
                recommended_actions=[
                    "Recommended only, not executed: inspect firewall logs for reconnaissance from source IP.",
                    "Recommended only, not executed: verify whether source IP is an authorized scanner.",
                ],
                needs_human=confidence < cfg.confidence_threshold,
            )

        if is_ssh_bruteforce:
            confidence = 0.88 if flow_count >= cfg.netflow_ssh_min_flows * 1.5 else 0.74
            return TriageReport(
                alert_id=alert.id,
                verdict="true_positive",
                severity="high",
                confidence=round(confidence, 4),
                mitre_technique=make_mitre_technique("T1110"),
                reasoning=(
                    f"Rules baseline matched netflow SSH brute-force thresholds: top_dst_port_is_ssh=True, "
                    f"flow_count={int(flow_count)}, distinct_dst_ips={int(dst_ips)}, "
                    f"packets_per_flow={packets_per_flow:.2f}."
                ),
                evidence=[
                    {
                        "rule": "netflow_ssh_bruteforce",
                        "flow_count": int(flow_count),
                        "packets_per_flow": round(packets_per_flow, 2),
                        "distinct_dst_ips": int(dst_ips),
                    }
                ],
                recommended_actions=[
                    "Recommended only, not executed: correlate netflow burst with host SSH auth logs.",
                    "Recommended only, not executed: consider rate-limiting SSH access from source IP.",
                ],
                needs_human=confidence < cfg.confidence_threshold,
            )

        # Benign or ambiguous netflow window
        borderline = (
            dst_ports >= max(5, cfg.netflow_portscan_min_ports // 2)
            and ports_per_ip >= 2.0
        )
        confidence = 0.52 if borderline else 0.82
        return TriageReport(
            alert_id=alert.id,
            verdict="false_positive",
            severity="low",
            confidence=round(confidence, 4),
            mitre_technique=None,
            reasoning=(
                f"Rules baseline found no attack threshold match in netflow window: "
                f"flow_count={int(flow_count)}, distinct_dst_ports={int(dst_ports)}, "
                f"distinct_dst_ips={int(dst_ips)}."
            ),
            evidence=[
                {
                    "rule": "netflow_benign",
                    "flow_count": int(flow_count),
                    "distinct_dst_ports": int(dst_ports),
                    "distinct_dst_ips": int(dst_ips),
                }
            ],
            recommended_actions=[
                "Recommended only, not executed: monitor if anomalous port fan-out recurs.",
            ],
            needs_human=confidence < cfg.confidence_threshold,
        )

    def _score_generic(
        self,
        alert: Alert,
        feats: dict[str, float | str],
        cfg: RulesConfig,
    ) -> TriageReport:
        confidence = 0.45
        return TriageReport(
            alert_id=alert.id,
            verdict="needs_review",
            severity="low",
            confidence=confidence,
            mitre_technique=None,
            reasoning=f"No rules defined for alert source '{alert.source}'; routing to human review.",
            evidence=[{"rule": "generic_fallback", "source": alert.source}],
            recommended_actions=[
                "Recommended only, not executed: escalate alert for manual analyst review.",
            ],
            needs_human=True,
        )


def _target_label(record: LabelledAlert) -> str:
    return f"{record.verdict}|{record.mitre_technique_id or 'NONE'}"


def _predicted_label(report: TriageReport) -> str:
    tech = report.mitre_technique.id if report.mitre_technique is not None else "NONE"
    return f"{report.verdict}|{tech}"


def tune_rules_config(
    records: Sequence[LabelledAlert],
    *,
    confidence_threshold: float = 0.60,
    n_splits: int = 5,
    random_state: int = 42,
) -> RulesConfig:
    """
    Tune ``RulesConfig`` thresholds on ``dev.jsonl`` using stratified CV macro-F1.

    Falls back cleanly when fewer folds are possible on small datasets.
    """
    if len(records) < 4:
        return RulesConfig(confidence_threshold=confidence_threshold)

    y = [_target_label(r) for r in records]
    min_class_count = min(y.count(lbl) for lbl in set(y))
    actual_splits = max(2, min(n_splits, min_class_count))

    if min_class_count < 2:
        folds: list[tuple[list[int], list[int]]] = [(list(range(len(records))), list(range(len(records))))]
    else:
        skf = StratifiedKFold(n_splits=actual_splits, shuffle=True, random_state=random_state)
        folds = [(train_idx.tolist(), val_idx.tolist()) for train_idx, val_idx in skf.split(records, y)]

    # Compact, interpretable domain grid
    grid = product(
        (4, 5, 6),          # auth_min_failed
        (10, 20, 35),       # netflow_portscan_min_ports
        (3.0, 5.0),         # netflow_portscan_min_ports_per_ip
        (20, 35, 50),       # netflow_ssh_min_flows
        (8.0, 12.0),        # netflow_ssh_min_packets_per_flow
    )

    best_score = -1.0
    best_cfg = RulesConfig(confidence_threshold=confidence_threshold)

    for auth_f, ps_ports, ps_ratio, ssh_flows, ssh_ppf in grid:
        cfg = RulesConfig(
            auth_min_failed=auth_f,
            netflow_portscan_min_ports=ps_ports,
            netflow_portscan_min_ports_per_ip=ps_ratio,
            netflow_ssh_min_flows=ssh_flows,
            netflow_ssh_min_packets_per_flow=ssh_ppf,
            confidence_threshold=confidence_threshold,
        )
        baseline = RulesBaseline(cfg)
        fold_scores: list[float] = []
        for _, val_idx in folds:
            val_records = [records[i] for i in val_idx]
            y_true = [_target_label(r) for r in val_records]
            y_pred = [_predicted_label(baseline.predict_one(r.alert)) for r in val_records]
            fold_scores.append(float(f1_score(y_true, y_pred, average="macro", zero_division=0)))
        mean_score = sum(fold_scores) / len(fold_scores)
        if mean_score > best_score:
            best_score = mean_score
            best_cfg = cfg

    return best_cfg
