"""
soc_agent.baselines.scorer
==========================
Reusable scoring and per-dataset evaluation helpers for the Rules and ML baselines.
Designed to be imported directly by Phase 7 ``eval.run_eval``.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

from soc_agent.baselines.ml import MLBaseline
from soc_agent.baselines.rules import RulesBaseline, RulesConfig
from soc_agent.config import get_settings
from soc_agent.schemas import Alert, LabelledAlert, TriageReport

BaselineMethod = Literal["rules", "ml"]

RULES_FILENAME = "rules_config.json"
ML_FILENAME = "ml_baseline.joblib"


def _resolve_baselines_dir(baselines_dir: Path | None = None) -> Path:
    if baselines_dir is not None:
        return Path(baselines_dir)
    return get_settings().baselines_dir


def load_rules_baseline(baselines_dir: Path | None = None) -> RulesBaseline:
    """Load saved ``RulesConfig`` if present, otherwise return default ``RulesBaseline``."""
    bdir = _resolve_baselines_dir(baselines_dir)
    cfg_path = bdir / RULES_FILENAME
    if cfg_path.is_file():
        return RulesBaseline(RulesConfig.load(cfg_path))
    return RulesBaseline(RulesConfig(confidence_threshold=get_settings().confidence_threshold))


def load_ml_baseline(baselines_dir: Path | None = None) -> MLBaseline:
    """Load the trained ``MLBaseline`` artifact from ``baselines_dir``."""
    bdir = _resolve_baselines_dir(baselines_dir)
    model_path = bdir / ML_FILENAME
    if not model_path.is_file():
        raise FileNotFoundError(
            f"ML baseline model not found at {model_path}. "
            "Run `python -m soc_agent.baselines.train` first."
        )
    return MLBaseline.load(model_path)


def score_alerts(
    alerts: Sequence[Alert],
    *,
    method: BaselineMethod = "ml",
    baselines_dir: Path | None = None,
) -> list[TriageReport]:
    """Score a sequence of ``Alert`` objects using either ``'rules'`` or ``'ml'``."""
    if method == "rules":
        return load_rules_baseline(baselines_dir).predict(alerts)
    if method == "ml":
        return load_ml_baseline(baselines_dir).predict(alerts)
    raise ValueError(f"Unsupported baseline method: {method!r}")


def score_all_baselines(
    alerts: Sequence[Alert],
    *,
    baselines_dir: Path | None = None,
) -> dict[str, list[TriageReport]]:
    """Score ``alerts`` with both ``rules`` and ``ml`` baselines."""
    return {
        "rules": score_alerts(alerts, method="rules", baselines_dir=baselines_dir),
        "ml": score_alerts(alerts, method="ml", baselines_dir=baselines_dir),
    }


def _compute_slice_metrics(
    records: Sequence[LabelledAlert],
    reports: Sequence[TriageReport],
) -> dict[str, Any]:
    """Compute verdict and MITRE technique metrics for one dataset slice."""
    y_true_verdict = [r.verdict for r in records]
    y_pred_verdict = [rep.verdict for rep in reports]

    y_true_bin = [1 if v == "true_positive" else 0 for v in y_true_verdict]
    y_pred_bin = [1 if v == "true_positive" else 0 for v in y_pred_verdict]

    tp_pos = sum(1 for yt, yp in zip(y_true_bin, y_pred_bin) if yt == 1 and yp == 1)
    fn_cnt = sum(1 for yt, yp in zip(y_true_bin, y_pred_bin) if yt == 1 and yp == 0)
    fnr = (fn_cnt / (tp_pos + fn_cnt)) if (tp_pos + fn_cnt) > 0 else 0.0

    # MITRE top-1 accuracy across all records (None == None for benign) and on positives only
    mitre_matches_all = [
        (r.mitre_technique_id or None)
        == (rep.mitre_technique.id if rep.mitre_technique is not None else None)
        for r, rep in zip(records, reports)
    ]
    pos_indices = [i for i, r in enumerate(records) if r.mitre_technique_id is not None]
    mitre_acc_pos = (
        sum(1 for i in pos_indices if mitre_matches_all[i]) / len(pos_indices)
        if pos_indices
        else 0.0
    )

    needs_human_count = sum(1 for rep in reports if rep.needs_human)

    return {
        "n": len(records),
        "n_true_positive": sum(y_true_bin),
        "n_false_positive": len(records) - sum(y_true_bin),
        "verdict_accuracy": round(float(accuracy_score(y_true_verdict, y_pred_verdict)), 4),
        "tp_precision": round(
            float(precision_score(y_true_bin, y_pred_bin, zero_division=0)), 4
        ),
        "tp_recall": round(float(recall_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
        "tp_f1": round(float(f1_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
        "false_negative_rate": round(float(fnr), 4),
        "mitre_top1_accuracy_all": round(sum(mitre_matches_all) / len(records), 4),
        "mitre_top1_accuracy_positives": round(float(mitre_acc_pos), 4),
        "needs_human_rate": round(needs_human_count / len(records), 4),
    }


def compute_per_dataset_metrics(
    records: Sequence[LabelledAlert],
    reports: Sequence[TriageReport],
) -> dict[str, dict[str, Any]]:
    """
    Compute evaluation metrics separately for each ``source_dataset`` present in ``records``.

    Reports separate metrics per dataset (``loghub``, ``cicids2017``, ``synthetic``)
    and ``real_combined`` (only when at least one real dataset is present). Never collapses
    into a single unsegmented number.
    """
    if len(records) != len(reports):
        raise ValueError(
            f"records ({len(records)}) and reports ({len(reports)}) length mismatch"
        )
    if not records:
        return {}

    grouped_recs: dict[str, list[LabelledAlert]] = defaultdict(list)
    grouped_reps: dict[str, list[TriageReport]] = defaultdict(list)
    for rec, rep in zip(records, reports):
        grouped_recs[rec.source_dataset].append(rec)
        grouped_reps[rec.source_dataset].append(rep)

    results: dict[str, dict[str, Any]] = {}
    for ds in ("loghub", "cicids2017", "synthetic"):
        if ds in grouped_recs:
            results[ds] = _compute_slice_metrics(grouped_recs[ds], grouped_reps[ds])

    real_recs = grouped_recs.get("loghub", []) + grouped_recs.get("cicids2017", [])
    real_reps = grouped_reps.get("loghub", []) + grouped_reps.get("cicids2017", [])
    if real_recs:
        results["real_only"] = _compute_slice_metrics(real_recs, real_reps)

    return results
