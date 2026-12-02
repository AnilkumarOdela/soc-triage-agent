"""
soc_agent.baselines
===================
Rules and scikit-learn baselines that emit ``TriageReport`` verdicts.
"""
from soc_agent.baselines.features import (
    ALL_FEATURE_COLUMNS,
    FORBIDDEN_ALERT_FIELDS,
    FORBIDDEN_FEATURE_KEYS,
    extract_alert_features,
)
from soc_agent.baselines.ml import MLBaseline
from soc_agent.baselines.rules import RulesBaseline, RulesConfig
from soc_agent.baselines.scorer import (
    compute_per_dataset_metrics,
    load_ml_baseline,
    load_rules_baseline,
    score_alerts,
    score_all_baselines,
)

__all__ = [
    "ALL_FEATURE_COLUMNS",
    "FORBIDDEN_ALERT_FIELDS",
    "FORBIDDEN_FEATURE_KEYS",
    "MLBaseline",
    "RulesBaseline",
    "RulesConfig",
    "compute_per_dataset_metrics",
    "extract_alert_features",
    "load_ml_baseline",
    "load_rules_baseline",
    "score_alerts",
    "score_all_baselines",
]
