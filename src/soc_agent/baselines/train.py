"""
soc_agent.baselines.train
=========================
One-command training and cross-validation script for Phase 4 baselines.

Strictly reads ONLY ``data/labelled/dev.jsonl`` (never ``test.jsonl``), tunes rules
and selects the better ML model (Logistic Regression vs Random Forest) via
StratifiedKFold CV, reports metrics separately per ``source_dataset``, and saves
artifacts into ``models/baselines/`` (or ``--out-dir``).

Usage:
    python -m soc_agent.baselines.train
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

from sklearn.model_selection import StratifiedKFold

from soc_agent.baselines.ml import MLBaseline, decode_target, encode_target
from soc_agent.baselines.rules import RulesBaseline, make_mitre_technique, tune_rules_config
from soc_agent.baselines.scorer import (
    ML_FILENAME,
    RULES_FILENAME,
    compute_per_dataset_metrics,
)
from soc_agent.config import get_settings
from soc_agent.schemas import LabelledAlert, TriageReport

REPORT_FILENAME = "dev_cv_report.json"


def load_labelled_jsonl(path: Path) -> list[LabelledAlert]:
    """Load ``LabelledAlert`` records from a JSONL file."""
    if not path.is_file():
        raise FileNotFoundError(f"Labelled split not found: {path}")
    records: list[LabelledAlert] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            records.append(LabelledAlert.model_validate_json(stripped))
    return records


def _cv_rules_reports(
    records: list[LabelledAlert],
    *,
    confidence_threshold: float,
    n_splits: int,
    random_state: int,
) -> tuple[RulesBaseline, list[TriageReport]]:
    """Compute honest out-of-fold CV predictions for ``RulesBaseline`` plus final tuned config."""
    y = [encode_target(r) for r in records]
    min_count = min(y.count(lbl) for lbl in set(y))
    actual_splits = max(2, min(n_splits, min_count))

    oof_reports: list[TriageReport | None] = [None] * len(records)
    if min_count < 2:
        tuned = tune_rules_config(
            records, confidence_threshold=confidence_threshold, n_splits=actual_splits, random_state=random_state
        )
        baseline = RulesBaseline(tuned)
        return baseline, baseline.predict([r.alert for r in records])

    skf = StratifiedKFold(n_splits=actual_splits, shuffle=True, random_state=random_state)
    for train_idx, val_idx in skf.split(records, y):
        train_recs = [records[i] for i in train_idx]
        fold_cfg = tune_rules_config(
            train_recs,
            confidence_threshold=confidence_threshold,
            n_splits=max(2, actual_splits - 1),
            random_state=random_state,
        )
        fold_baseline = RulesBaseline(fold_cfg)
        for idx in val_idx:
            oof_reports[idx] = fold_baseline.predict_one(records[idx].alert)

    final_cfg = tune_rules_config(
        records,
        confidence_threshold=confidence_threshold,
        n_splits=actual_splits,
        random_state=random_state,
    )
    return RulesBaseline(final_cfg), [rep for rep in oof_reports if rep is not None]


def _oof_ml_reports(
    records: list[LabelledAlert],
    ml_baseline: MLBaseline,
) -> list[TriageReport]:
    """Convert CV out-of-fold ML label predictions into ``TriageReport`` objects."""
    reports: list[TriageReport] = []
    for rec, pred_lbl in zip(records, ml_baseline.cv_oof_predictions):
        verdict, tech_id = decode_target(pred_lbl)
        reports.append(
            TriageReport(
                alert_id=rec.alert.id,
                verdict=verdict,
                severity="high" if verdict == "true_positive" else "low",
                confidence=1.0,
                mitre_technique=make_mitre_technique(tech_id),
                reasoning="Out-of-fold CV prediction.",
                evidence=[],
                recommended_actions=[],
                needs_human=False,
            )
        )
    return reports


def train_baselines(
    *,
    dev_path: Path = Path("data/labelled/dev.jsonl"),
    out_dir: Path | None = None,
    n_splits: int = 5,
    random_state: int = 42,
) -> dict[str, Any]:
    """
    Tune and train both baselines on ``dev_path`` (never ``test.jsonl``),
    save artifacts to ``out_dir``, and return a structured CV summary.
    """
    if dev_path.name == "test.jsonl":
        raise ValueError("Refusing to train or tune on locked test.jsonl")

    settings = get_settings()
    target_dir = out_dir or settings.baselines_dir
    target_dir.mkdir(parents=True, exist_ok=True)

    records = load_labelled_jsonl(dev_path)
    if not records:
        raise ValueError(f"No labelled records found in {dev_path}")

    dataset_counts = dict(sorted(Counter(r.source_dataset for r in records).items()))

    rules_baseline, rules_oof = _cv_rules_reports(
        records,
        confidence_threshold=settings.confidence_threshold,
        n_splits=n_splits,
        random_state=random_state,
    )
    ml_baseline = MLBaseline.fit_and_select(
        records,
        confidence_threshold=settings.confidence_threshold,
        n_splits=n_splits,
        random_state=random_state,
    )
    ml_oof = _oof_ml_reports(records, ml_baseline)

    rules_baseline.config.save(target_dir / RULES_FILENAME)
    ml_baseline.save(target_dir / ML_FILENAME)

    rules_metrics = compute_per_dataset_metrics(records, rules_oof)
    ml_metrics = compute_per_dataset_metrics(records, ml_oof)

    report: dict[str, Any] = {
        "dev_path": str(dev_path),
        "dev_record_count": len(records),
        "dataset_counts": dataset_counts,
        "loghub_present": "loghub" in dataset_counts,
        "n_splits": n_splits,
        "rules_config": rules_baseline.config.model_dump(),
        "ml_selected_model": {
            "family": ml_baseline.model_family,
            "label": ml_baseline.model_label,
        },
        "ml_candidates_cv": [
            {
                "family": c.family,
                "label": c.label,
                "macro_f1": c.macro_f1,
                "accuracy": c.accuracy,
            }
            for c in ml_baseline.candidate_results
        ],
        "ml_top_features": [
            {"feature": name, "importance": score}
            for name, score in ml_baseline.top_features
        ],
        "cv_metrics_per_dataset": {
            "rules": rules_metrics,
            "ml": ml_metrics,
        },
    }

    (target_dir / REPORT_FILENAME).write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report


def _print_summary(report: dict[str, Any], out_dir: Path) -> None:
    print(
        f"Trained baselines on {report['dev_record_count']} dev records "
        f"(datasets={report['dataset_counts']})"
    )
    if not report["loghub_present"]:
        print(
            "Note: 'loghub' has 0 rows in dev.jsonl right now; rebuild splits after "
            "labelling LogHub windows and re-run this command to include LogHub."
        )

    print("\nML candidate 5-fold CV (macro-F1 / accuracy across all dev records):")
    for cand in report["ml_candidates_cv"]:
        marker = " <-- SELECTED" if cand["label"] == report["ml_selected_model"]["label"] else ""
        print(
            f"  - {cand['label']}: macro_f1={cand['macro_f1']:.4f}, "
            f"acc={cand['accuracy']:.4f}{marker}"
        )

    print("\nTop ML features:")
    for item in report["ml_top_features"][:10]:
        print(f"  - {item['feature']}: {item['importance']:.4f}")

    for baseline_name in ("rules", "ml"):
        print(f"\nDev CV metrics ({baseline_name}) per source_dataset:")
        ds_metrics = report["cv_metrics_per_dataset"][baseline_name]
        for ds_name, m in ds_metrics.items():
            print(
                f"  [{ds_name}] n={m['n']} | verdict_acc={m['verdict_accuracy']:.4f} | "
                f"tp_P={m['tp_precision']:.4f} tp_R={m['tp_recall']:.4f} tp_F1={m['tp_f1']:.4f} | "
                f"FNR={m['false_negative_rate']:.4f} | mitre_top1_all={m['mitre_top1_accuracy_all']:.4f} "
                f"(pos={m['mitre_top1_accuracy_positives']:.4f})"
            )

    print(f"\nSaved artifacts to {out_dir}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Tune and train Phase 4 rules + ML baselines on dev.jsonl only."
    )
    parser.add_argument(
        "--dev",
        type=Path,
        default=Path("data/labelled/dev.jsonl"),
        help="Path to dev.jsonl (never test.jsonl).",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output directory for trained baseline artifacts (defaults to BASELINES_DIR).",
    )
    parser.add_argument("--splits", type=int, default=5, help="Stratified CV fold count.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed.")
    args = parser.parse_args(argv)

    out_dir = args.out_dir or get_settings().baselines_dir
    report = train_baselines(
        dev_path=args.dev,
        out_dir=out_dir,
        n_splits=args.splits,
        random_state=args.seed,
    )
    _print_summary(report, out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
