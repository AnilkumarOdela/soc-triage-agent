"""
soc_agent.baselines.ml
======================
Scikit-learn baseline model comparing Logistic Regression and Random Forest
via stratified cross-validation on ``dev.jsonl``, keeping the better model, and
outputting validated ``TriageReport`` objects.

Uses ONLY leak-free features from ``soc_agent.baselines.features``.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from soc_agent.baselines.features import (
    CATEGORICAL_FEATURES,
    NUMERIC_FEATURES,
    alerts_to_dataframe,
    extract_alert_features,
)
from soc_agent.baselines.rules import make_mitre_technique
from soc_agent.schemas import Alert, LabelledAlert, Severity, TriageReport, Verdict

_VALID_VERDICTS: frozenset[str] = frozenset({"true_positive", "false_positive", "needs_review"})


def encode_target(record: LabelledAlert) -> str:
    """Encode ``(verdict, mitre_technique_id)`` as a single classification target."""
    return f"{record.verdict}|{record.mitre_technique_id or 'NONE'}"


def decode_target(label: str) -> tuple[Verdict, str | None]:
    """Decode a classification target back into ``(verdict, mitre_technique_id)``."""
    parts = label.split("|", 1)
    raw_verdict = parts[0]
    verdict: Verdict = raw_verdict if raw_verdict in _VALID_VERDICTS else "needs_review"  # type: ignore[assignment]
    tech_id = parts[1] if len(parts) > 1 and parts[1] != "NONE" else None
    return verdict, tech_id


def _build_preprocessor() -> ColumnTransformer:
    """Create a leak-free scikit-learn ColumnTransformer."""
    return ColumnTransformer(
        transformers=[
            ("cat", OneHotEncoder(handle_unknown="ignore"), list(CATEGORICAL_FEATURES)),
            ("num", StandardScaler(), list(NUMERIC_FEATURES)),
        ],
        remainder="drop",
    )


def _make_candidate_pipelines(random_state: int = 42) -> list[tuple[str, str, Pipeline]]:
    """Return candidate ``(family, label, Pipeline)`` configs for LR vs RF selection."""
    candidates: list[tuple[str, str, Pipeline]] = []
    for c_val in (0.1, 1.0, 10.0):
        candidates.append(
            (
                "logistic_regression",
                f"LogisticRegression(C={c_val})",
                Pipeline(
                    [
                        ("prep", _build_preprocessor()),
                        (
                            "clf",
                            LogisticRegression(
                                C=c_val,
                                max_iter=2000,
                                class_weight="balanced",
                                random_state=random_state,
                            ),
                        ),
                    ]
                ),
            )
        )
    for max_depth in (4, 8, None):
        candidates.append(
            (
                "random_forest",
                f"RandomForestClassifier(max_depth={max_depth})",
                Pipeline(
                    [
                        ("prep", _build_preprocessor()),
                        (
                            "clf",
                            RandomForestClassifier(
                                n_estimators=200,
                                max_depth=max_depth,
                                class_weight="balanced_subsample",
                                random_state=random_state,
                            ),
                        ),
                    ]
                ),
            )
        )
    return candidates


def _clean_feature_name(raw_name: str) -> str:
    """Strip ColumnTransformer prefix (e.g. ``num__flow_count`` -> ``flow_count``)."""
    if "__" in raw_name:
        return raw_name.split("__", 1)[1]
    return raw_name


def extract_feature_importances(pipeline: Pipeline, top_k: int = 12) -> list[tuple[str, float]]:
    """Extract sorted ``(feature_name, importance)`` pairs from a fitted pipeline."""
    prep: ColumnTransformer = pipeline.named_steps["prep"]
    clf = pipeline.named_steps["clf"]
    feature_names = [_clean_feature_name(name) for name in prep.get_feature_names_out()]

    if hasattr(clf, "feature_importances_"):
        weights = np.asarray(clf.feature_importances_, dtype=float)
    elif hasattr(clf, "coef_"):
        coef = np.asarray(clf.coef_, dtype=float)
        weights = np.mean(np.abs(coef), axis=0) if coef.ndim > 1 else np.abs(coef)
    else:
        return []

    total = float(np.sum(weights))
    if total > 0:
        weights = weights / total

    pairs = sorted(zip(feature_names, weights.tolist()), key=lambda item: -item[1])
    return [(name, round(score, 6)) for name, score in pairs[:top_k]]


@dataclass
class CandidateCVResult:
    """Cross-validation summary for one candidate ML model."""

    family: str
    label: str
    macro_f1: float
    accuracy: float


@dataclass
class MLBaseline:
    """Trained scikit-learn triage baseline with CV model-selection metadata."""

    pipeline: Pipeline
    model_family: str
    model_label: str
    confidence_threshold: float = 0.60
    candidate_results: list[CandidateCVResult] = field(default_factory=list)
    top_features: list[tuple[str, float]] = field(default_factory=list)
    cv_oof_predictions: list[str] = field(default_factory=list)

    @classmethod
    def fit_and_select(
        cls,
        records: Sequence[LabelledAlert],
        *,
        confidence_threshold: float = 0.60,
        n_splits: int = 5,
        random_state: int = 42,
    ) -> "MLBaseline":
        """
        Compare Logistic Regression and Random Forest via StratifiedKFold CV on
        ``records`` (``dev.jsonl``), keep the best model, and fit it on all ``records``.
        """
        if len(records) < 4:
            raise ValueError("Need at least 4 labelled records to train MLBaseline")

        alerts = [r.alert for r in records]
        x_df = alerts_to_dataframe(alerts)
        y = np.asarray([encode_target(r) for r in records])

        unique_classes, counts = np.unique(y, return_counts=True)
        min_count = int(np.min(counts))
        actual_splits = max(2, min(n_splits, min_count))

        if len(unique_classes) < 2 or min_count < 2:
            # Tiny/single-class edge case (e.g. minimal unit test fixtures)
            family, label, pipe = _make_candidate_pipelines(random_state)[0]
            pipe.fit(x_df, y)
            return cls(
                pipeline=pipe,
                model_family=family,
                model_label=label,
                confidence_threshold=confidence_threshold,
                candidate_results=[
                    CandidateCVResult(family=family, label=label, macro_f1=1.0, accuracy=1.0)
                ],
                top_features=extract_feature_importances(pipe),
                cv_oof_predictions=y.tolist(),
            )

        cv = StratifiedKFold(n_splits=actual_splits, shuffle=True, random_state=random_state)
        candidate_results: list[CandidateCVResult] = []
        best_score = -1.0
        best_tuple: tuple[str, str, Pipeline, list[str]] | None = None

        for family, label, pipe in _make_candidate_pipelines(random_state):
            oof_pred = cross_val_predict(pipe, x_df, y, cv=cv, method="predict")
            macro_f1 = float(f1_score(y, oof_pred, average="macro", zero_division=0))
            acc = float(accuracy_score(y, oof_pred))
            candidate_results.append(
                CandidateCVResult(
                    family=family,
                    label=label,
                    macro_f1=round(macro_f1, 6),
                    accuracy=round(acc, 6),
                )
            )
            if macro_f1 > best_score:
                best_score = macro_f1
                best_tuple = (family, label, pipe, oof_pred.tolist())

        assert best_tuple is not None
        best_family, best_label, best_pipe, best_oof = best_tuple
        best_pipe.fit(x_df, y)

        return cls(
            pipeline=best_pipe,
            model_family=best_family,
            model_label=best_label,
            confidence_threshold=confidence_threshold,
            candidate_results=candidate_results,
            top_features=extract_feature_importances(best_pipe),
            cv_oof_predictions=best_oof,
        )

    def predict(self, alerts: Sequence[Alert]) -> list[TriageReport]:
        """Score a sequence of ``Alert`` objects into validated ``TriageReport``s."""
        if not alerts:
            return []

        x_df = alerts_to_dataframe(list(alerts))
        probas = self.pipeline.predict_proba(x_df)
        classes = list(self.pipeline.classes_)
        top_feat_names = [name for name, _ in self.top_features[:4]]

        reports: list[TriageReport] = []
        for idx, alert in enumerate(alerts):
            row_proba = probas[idx]
            best_pos = int(np.argmax(row_proba))
            confidence = float(min(1.0, max(0.0, row_proba[best_pos])))
            verdict, tech_id = decode_target(str(classes[best_pos]))
            mitre = make_mitre_technique(tech_id)
            needs_human = confidence < self.confidence_threshold

            severity: Severity
            if verdict == "true_positive":
                severity = "high" if confidence >= 0.80 else "medium"
            else:
                severity = "low"

            safe_feats = extract_alert_features(alert)
            evidence_summary: dict[str, Any] = {
                "model": self.model_label,
                "predicted_class": str(classes[best_pos]),
                "confidence": round(confidence, 4),
            }
            for fname in top_feat_names:
                if fname in safe_feats:
                    evidence_summary[fname] = safe_feats[fname]

            if verdict == "true_positive":
                actions = [
                    "Recommended only, not executed: validate alert context and source IP activity.",
                    "Recommended only, not executed: isolate or rate-limit offending source if confirmed.",
                ]
            else:
                actions = [
                    "Recommended only, not executed: close if consistent with benign baseline behavior.",
                ]

            reports.append(
                TriageReport(
                    alert_id=alert.id,
                    verdict=verdict,
                    severity=severity,
                    confidence=round(confidence, 4),
                    mitre_technique=mitre,
                    reasoning=(
                        f"ML baseline ({self.model_label}) predicted verdict={verdict}, "
                        f"technique={tech_id or 'NONE'} with confidence={confidence:.3f}."
                    ),
                    evidence=[evidence_summary],
                    recommended_actions=actions,
                    needs_human=needs_human,
                )
            )
        return reports

    def predict_one(self, alert: Alert) -> TriageReport:
        """Score a single ``Alert``."""
        return self.predict([alert])[0]

    def save(self, path: Path) -> None:
        """Persist the fitted ``MLBaseline`` to disk via ``joblib``."""
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @classmethod
    def load(cls, path: Path) -> "MLBaseline":
        """Load a saved ``MLBaseline`` from disk."""
        obj = joblib.load(path)
        if not isinstance(obj, cls):
            raise TypeError(f"Expected MLBaseline in {path}, got {type(obj).__name__}")
        return obj
