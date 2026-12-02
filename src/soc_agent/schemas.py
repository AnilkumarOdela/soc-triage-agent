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


# ── Store / API / UI Service Models (Phase 6A) ───────────────────────────────

FeedbackDecision = Literal["accept", "reject"]


class FeedbackCreate(BaseModel):
    """Input payload for ``POST /feedback``."""

    alert_id: str = Field(..., min_length=1, max_length=128)
    decision: FeedbackDecision
    comment: str = Field(default="", max_length=2000)


class FeedbackRecord(BaseModel):
    """Stored analyst feedback entry."""

    id: int
    alert_id: str
    decision: FeedbackDecision
    comment: str = ""
    created_at: str
    is_demo: bool = False


class TriageRunRecord(BaseModel):
    """Stored triage execution trace + report fields."""

    run_id: str
    alert_id: str
    source_dataset: SourceDataset
    created_at: str
    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    mitre_technique_id: str | None = None
    mitre_technique_name: str | None = None
    reasoning: str
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    needs_human: bool
    retrieved_technique_ids: list[str] = Field(default_factory=list)
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    tools_returned_data: list[str] = Field(default_factory=list)
    tool_failures: list[str] = Field(default_factory=list)
    latency_ms: float = Field(default=0.0, ge=0.0)
    retries: int = Field(default=0, ge=0)
    validation_errors: list[str] = Field(default_factory=list)
    hallucinated_technique_ids: list[str] = Field(default_factory=list)
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    total_tokens: int | None = Field(default=None, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    cache_hit: bool = False
    model: str = ""
    prompt_version: str = ""
    used_rag: bool = True
    used_tools: bool = True
    fallback_used: bool = False
    is_demo: bool = False


class TriageResponse(BaseModel):
    """Response payload for ``POST /triage``."""

    alert: Alert
    report: TriageReport
    run: TriageRunRecord
    is_demo: bool = False


class AlertListItem(BaseModel):
    """Alert row joined with latest triage decision and feedback status."""

    id: str
    timestamp: str
    source: AlertSource
    source_dataset: SourceDataset
    host: str
    src_ip: str
    dst_ip: str | None = None
    user: str | None = None
    event_type: str
    verdict: Verdict | None = None
    severity: Severity | None = None
    confidence: float | None = None
    mitre_technique_id: str | None = None
    mitre_technique_name: str | None = None
    needs_human: bool = False
    reasoning: str | None = None
    feedback_status: FeedbackDecision | None = None
    triaged_at: str | None = None
    is_demo: bool = False


class AlertListResponse(BaseModel):
    """Paginated response for ``GET /alerts``."""

    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    is_demo: bool = False
    items: list[AlertListItem] = Field(default_factory=list)


class AlertDetailResponse(BaseModel):
    """Full detail response for ``GET /alerts/{id}``."""

    alert: Alert
    latest_report: TriageReport | None = None
    latest_run: TriageRunRecord | None = None
    runs: list[TriageRunRecord] = Field(default_factory=list)
    feedback: list[FeedbackRecord] = Field(default_factory=list)
    is_demo: bool = False


class HistoryItem(BaseModel):
    """Row returned by ``GET /history``."""

    run_id: str
    alert_id: str
    timestamp: str
    created_at: str
    source: AlertSource
    source_dataset: SourceDataset
    host: str
    src_ip: str
    user: str | None = None
    event_type: str
    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    mitre_technique_id: str | None = None
    mitre_technique_name: str | None = None
    needs_human: bool
    model: str = ""
    prompt_version: str = ""
    latency_ms: float = Field(default=0.0, ge=0.0)
    total_tokens: int | None = None
    cost_usd: float = Field(default=0.0, ge=0.0)
    retries: int = 0
    fallback_used: bool = False
    feedback_status: FeedbackDecision | None = None
    is_demo: bool = False


class HistoryResponse(BaseModel):
    """Paginated response for ``GET /history``."""

    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    is_demo: bool = False
    items: list[HistoryItem] = Field(default_factory=list)


class SeverityTimePoint(BaseModel):
    date: str
    severity: Severity
    count: int = Field(ge=0)


class TechniqueCount(BaseModel):
    technique_id: str
    technique_name: str
    count: int = Field(ge=0)


class TechniqueDayPoint(BaseModel):
    date: str
    technique_id: str
    technique_name: str
    count: int = Field(ge=0)


class SourceIPCount(BaseModel):
    src_ip: str
    count: int = Field(ge=0)
    true_positive_count: int = Field(default=0, ge=0)


class NameCount(BaseModel):
    name: str
    count: int = Field(ge=0)


class ConfidenceBin(BaseModel):
    bin_label: str
    bin_start: float
    bin_end: float
    count: int = Field(ge=0)


class NeedsHumanTimePoint(BaseModel):
    date: str
    total: int = Field(ge=0)
    needs_human_count: int = Field(ge=0)
    rate: float = Field(ge=0.0, le=1.0)


class AgreementByVerdict(BaseModel):
    verdict: Verdict
    total_feedback: int = Field(ge=0)
    accept_count: int = Field(ge=0)
    reject_count: int = Field(ge=0)
    agreement_rate: float = Field(ge=0.0, le=1.0)


class MetricsSummaryResponse(BaseModel):
    """SQL-aggregated dashboard metrics returned by ``GET /metrics/summary``."""

    total_alerts: int = Field(default=0, ge=0)
    triaged_alerts: int = Field(default=0, ge=0)
    total_runs: int = Field(default=0, ge=0)
    open_alerts_count: int = Field(default=0, ge=0)
    needs_human_count: int = Field(default=0, ge=0)
    needs_human_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    average_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    false_positive_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    counts_by_verdict: dict[str, int] = Field(default_factory=dict)
    counts_by_dataset: dict[str, int] = Field(default_factory=dict)
    counts_by_source: dict[str, int] = Field(default_factory=dict)
    counts_by_technique: list[TechniqueCount] = Field(default_factory=list)
    alerts_over_time: list[SeverityTimePoint] = Field(default_factory=list)
    technique_by_day: list[TechniqueDayPoint] = Field(default_factory=list)
    top_source_ips: list[SourceIPCount] = Field(default_factory=list)
    top_targeted_users: list[NameCount] = Field(default_factory=list)
    top_dst_ports: list[NameCount] = Field(default_factory=list)
    confidence_histogram: list[ConfidenceBin] = Field(default_factory=list)
    needs_human_over_time: list[NeedsHumanTimePoint] = Field(default_factory=list)
    latency_p50_ms: float = Field(default=0.0, ge=0.0)
    latency_p95_ms: float = Field(default=0.0, ge=0.0)
    validation_failure_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    retry_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    hallucinated_id_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    tool_failure_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    tool_call_failure_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    avg_tokens_per_alert: float = Field(default=0.0, ge=0.0)
    total_tokens: int = Field(default=0, ge=0)
    avg_cost_per_alert_usd: float = Field(default=0.0, ge=0.0)
    total_cost_usd: float = Field(default=0.0, ge=0.0)
    analyst_agreement_by_verdict: list[AgreementByVerdict] = Field(default_factory=list)
    is_demo: bool = False
    demo_row_count: int = Field(default=0, ge=0)
