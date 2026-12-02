"""
soc_agent.agent.validators
==========================
JSON parsing, Pydantic ``TriageReport`` validation, MITRE ATT&CK ID verification
against ``attack_ids()``, confidence-threshold gating, and safe fallback reports.
"""
from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, ValidationError

from soc_agent.schemas import Alert, TriageReport

_FENCE_RE = re.compile(
    r"^\s*```(?:json)?\s*\n?(.*?)\n?\s*```\s*$",
    re.DOTALL | re.IGNORECASE,
)


class ValidationOutcome(BaseModel):
    """Result of validating raw LLM output against ``TriageReport`` and ATT&CK IDs."""

    is_valid: bool
    report: TriageReport | None = None
    error: str | None = None
    hallucinated_technique_id: str | None = None


def strip_markdown_fences(raw_text: str) -> str:
    """Strip an outer ```json ... ``` code fence if present."""
    stripped = raw_text.strip()
    match = _FENCE_RE.match(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def validate_triage_output(
    raw_text: str,
    *,
    alert: Alert,
    valid_attack_ids: set[str],
    confidence_threshold: float = 0.60,
) -> ValidationOutcome:
    """
    Parse ``raw_text`` as JSON, validate against ``TriageReport``, verify any cited
    MITRE technique ID exists in ``valid_attack_ids``, and enforce ``needs_human``
    when ``confidence < confidence_threshold`` or ``verdict == 'needs_review'``.
    """
    cleaned = strip_markdown_fences(raw_text)
    if not cleaned:
        return ValidationOutcome(is_valid=False, error="Empty LLM response; expected JSON.")

    try:
        parsed: Any = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        return ValidationOutcome(
            is_valid=False,
            error=f"Invalid JSON: {exc.msg} at line {exc.lineno} column {exc.colno}.",
        )

    if not isinstance(parsed, dict):
        return ValidationOutcome(
            is_valid=False,
            error=f"Expected a JSON object for TriageReport, got {type(parsed).__name__}.",
        )

    # Ensure the report always carries the authoritative alert ID.
    payload = dict(parsed)
    if not payload.get("alert_id"):
        payload["alert_id"] = alert.id

    try:
        report = TriageReport.model_validate(payload)
    except ValidationError as exc:
        first_err = exc.errors()[0] if exc.errors() else {"loc": (), "msg": str(exc)}
        loc = ".".join(str(p) for p in first_err.get("loc", ()))
        msg = first_err.get("msg", str(exc))
        detail = f"Schema validation error at '{loc}': {msg}" if loc else f"Schema error: {msg}"
        return ValidationOutcome(is_valid=False, error=detail)

    if report.alert_id != alert.id:
        report = report.model_copy(update={"alert_id": alert.id})

    if report.mitre_technique is not None:
        tech_id = report.mitre_technique.id.strip().upper()
        if tech_id not in valid_attack_ids:
            return ValidationOutcome(
                is_valid=False,
                error=(
                    f"Hallucinated or unknown MITRE ATT&CK technique ID '{tech_id}'. "
                    "Choose an active technique ID from the provided context or set mitre_technique to null."
                ),
                hallucinated_technique_id=tech_id,
            )
        if tech_id != report.mitre_technique.id:
            report = report.model_copy(
                update={
                    "mitre_technique": report.mitre_technique.model_copy(update={"id": tech_id})
                }
            )

    if report.confidence < confidence_threshold or report.verdict == "needs_review":
        if not report.needs_human:
            report = report.model_copy(update={"needs_human": True})

    return ValidationOutcome(is_valid=True, report=report)


def build_fallback_report(
    alert: Alert,
    *,
    validation_errors: list[str] | None = None,
    reason: str | None = None,
) -> TriageReport:
    """
    Construct a safe ``needs_review`` fallback ``TriageReport`` with ``needs_human=True``
    when LLM output fails validation after retry. Never executes remediation.
    """
    errors = validation_errors or []
    summary = reason or (
        f"Automated triage output failed validation after retry ({errors[-1]})."
        if errors
        else "Automated triage output failed validation; escalated for human review."
    )
    return TriageReport(
        alert_id=alert.id,
        verdict="needs_review",
        severity="medium",
        confidence=0.0,
        mitre_technique=None,
        reasoning=summary,
        evidence=[],
        recommended_actions=[
            "Review raw alert telemetry and enrichment context manually (automated validation failed)."
        ],
        needs_human=True,
    )
