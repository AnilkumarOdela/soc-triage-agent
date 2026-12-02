"""
soc_agent.schemas
=================
Pydantic v2 models for the SOC Alert-Triage Agent.

All models that cross module boundaries are defined here.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


# ── Enumerations (as Literals so Pydantic enforces them) ─────────────────────

AlertSource = Literal["auth_log", "suricata", "zeek", "netflow"]

SourceDataset = Literal["loghub", "cicids2017", "synthetic"]

Verdict = Literal["true_positive", "false_positive", "needs_review"]

Severity = Literal["low", "medium", "high", "critical"]

AttackClass = Literal["ssh_bruteforce", "port_scan", "benign", "other"]


# ── Sub-models ────────────────────────────────────────────────────────────────


class MitreTechnique(BaseModel):
    """A single MITRE ATT&CK technique reference."""

    id: str = Field(
        ...,
        description="MITRE technique ID, e.g. 'T1078'.",
        examples=["T1078"],
    )
    name: str = Field(
        ...,
        description="Human-readable technique name.",
        examples=["Valid Accounts"],
    )


# ── Primary models ────────────────────────────────────────────────────────────


class Alert(BaseModel):
    """Normalised security alert ingested from any supported source."""

    id: str = Field(..., description="Unique alert identifier (UUID or source ID).")
    timestamp: datetime = Field(..., description="Event timestamp (UTC recommended).")
    source: AlertSource = Field(..., description="Origin log / sensor type.")
    source_dataset: SourceDataset = Field(
        ...,
        description="Origin dataset tag ('loghub', 'cicids2017', or 'synthetic').",
    )
    host: str = Field(..., description="Hostname or FQDN of the asset involved.")
    src_ip: str = Field(..., description="Source IP address.")
    dst_ip: str | None = Field(default=None, description="Destination IP address, if available.")
    user: str | None = Field(
        default=None,
        description="Username associated with the event, if available.",
    )
    event_type: str = Field(..., description="Short event category, e.g. 'failed_login'.")
    raw: str = Field(..., description="Original raw log line or JSON string.")
    features: dict[str, Any] = Field(
        default_factory=dict,
        description="Extracted numeric / categorical features for ML / rule evaluation.",
    )


class TriageReport(BaseModel):
    """Structured triage decision produced by the agent for a single alert."""

    alert_id: str = Field(..., description="ID of the Alert this report covers.")
    verdict: Verdict = Field(..., description="Triage verdict.")
    severity: Severity = Field(..., description="Assessed severity level.")
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Agent's confidence in the verdict (0 = no confidence, 1 = certain).",
    )
    mitre_technique: MitreTechnique | None = Field(
        default=None,
        description="Most relevant MITRE ATT&CK technique, or None if benign / none applies.",
    )
    reasoning: str = Field(..., description="Free-text explanation of the triage decision.")
    evidence: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Supporting evidence snippets, each as an arbitrary key-value dict.",
    )
    recommended_actions: list[str] = Field(
        default_factory=list,
        description="Ordered list of *recommended* (never auto-executed) remediation steps.",
    )
    needs_human: bool = Field(
        ...,
        description="True when the agent's confidence is insufficient and human review is required.",
    )

    @field_validator("confidence")
    @classmethod
    def _confidence_finite(cls, v: float) -> float:
        """Guard against NaN / Inf slipping past ge/le."""
        import math

        if not math.isfinite(v):
            raise ValueError("confidence must be a finite number")
        return v


class LabelledAlert(BaseModel):
    """Gold-labelled alert record used for training and offline evaluation."""

    alert: Alert = Field(..., description="Normalized Alert object.")
    source_dataset: SourceDataset = Field(
        ...,
        description="Origin dataset tag ('loghub', 'cicids2017', or 'synthetic').",
    )
    verdict: Verdict = Field(..., description="Gold triage verdict.")
    attack_class: AttackClass | None = Field(
        default=None,
        description="Normalized attack class ('ssh_bruteforce', 'port_scan', 'benign', 'other').",
    )
    mitre_technique_id: str | None = Field(
        default=None,
        description="MITRE ATT&CK technique ID (e.g. 'T1110', 'T1046'), or None for benign.",
    )
    label_source: str = Field(
        default="human",
        description="Provenance of the label (e.g. 'human', 'cicids2017_flow_label', 'synthetic_generator').",
    )
    notes: str | None = Field(default=None, description="Optional analyst or generator note.")

    @model_validator(mode="after")
    def _dataset_matches_alert(self) -> "LabelledAlert":
        """Ensure top-level source_dataset matches the wrapped Alert's source_dataset."""
        if self.source_dataset != self.alert.source_dataset:
            raise ValueError(
                f"source_dataset ({self.source_dataset}) must match alert.source_dataset "
                f"({self.alert.source_dataset})"
            )
        return self
