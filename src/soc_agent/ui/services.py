"""
soc_agent.ui.services
=====================
Unified service layer for the Streamlit UI supporting two modes behind one
interface:
  - ``api``: calls the FastAPI backend over HTTP.
  - ``demo``: reads directly from the seeded demo SQLite database (no backend or LLM).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import httpx

from soc_agent.agent.prompts import PROMPT_VERSION
from soc_agent.config import Settings, get_settings
from soc_agent.schemas import (
    Alert,
    AlertDetailResponse,
    AlertListResponse,
    FeedbackCreate,
    FeedbackRecord,
    HistoryResponse,
    MetricsSummaryResponse,
    TriageResponse,
)
from soc_agent.store.db import SOCStore
from soc_agent.store.demo_seed import seed_demo_database


class ServiceError(RuntimeError):
    """Raised when the API or store backend encounters an operational error."""


class SOCService:
    """Thin client/store facade used by all UI pages."""

    def __init__(
        self,
        *,
        mode: Literal["api", "demo"] = "demo",
        api_base_url: str | None = None,
        demo_db_path: Path | str | None = None,
        http_client: httpx.Client | None = None,
        settings: Settings | None = None,
        auto_seed_demo: bool = True,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.settings = settings or get_settings()
        self.mode: Literal["api", "demo"] = mode
        self.api_base_url = (api_base_url or self.settings.api_base_url).rstrip("/")
        self.demo_db_path = Path(demo_db_path) if demo_db_path is not None else self.settings.demo_db_path
        self._http_client = http_client
        self._timeout_seconds = timeout_seconds
        self._demo_store: SOCStore | None = None

        if self.mode == "demo":
            if not self.demo_db_path.exists() and auto_seed_demo:
                seed_demo_database(self.demo_db_path)
            if not self.demo_db_path.exists():
                raise ServiceError(f"Demo database not found: {self.demo_db_path}")
            self._demo_store = SOCStore(self.demo_db_path)

    def _require_demo_store(self) -> SOCStore:
        if self._demo_store is None:
            if not self.demo_db_path.exists():
                seed_demo_database(self.demo_db_path)
            self._demo_store = SOCStore(self.demo_db_path)
        return self._demo_store

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        clean_params = {k: v for k, v in (params or {}).items() if v is not None and v != ""}
        try:
            if self._http_client is not None:
                resp = self._http_client.request(
                    method,
                    path,
                    params=clean_params,
                    json=json_body,
                )
            else:
                url = f"{self.api_base_url}{path}"
                with httpx.Client(timeout=self._timeout_seconds) as client:
                    resp = client.request(method, url, params=clean_params, json=json_body)
        except httpx.HTTPError as exc:
            raise ServiceError(f"API request failed ({method} {path}): {exc}") from exc

        if resp.status_code == 404:
            return resp
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            raise ServiceError(f"API error {resp.status_code} on {path}: {detail}")
        return resp

    def health(self) -> dict[str, Any]:
        """Check backend health or demo store readiness."""
        if self.mode == "demo":
            store = self._require_demo_store()
            summary = store.get_metrics_summary()
            return {
                "status": "ok",
                "mode": "demo",
                "db_path": str(store.db_path),
                "prompt_version": PROMPT_VERSION,
                "total_alerts": summary.total_alerts,
                "is_demo": True,
            }
        resp = self._request("GET", "/health")
        if resp.status_code >= 400:
            raise ServiceError(f"Health check failed with status {resp.status_code}")
        data = resp.json()
        data["mode"] = "api"
        return data

    def triage_alert(
        self,
        alert: Alert,
        *,
        use_rag: bool = True,
        use_tools: bool = True,
        model: str | None = None,
    ) -> TriageResponse:
        """Submit an alert for live triage (API mode only)."""
        if self.mode == "demo":
            raise ServiceError(
                "Live LLM triage requires API mode (no backend/LLM is used in Demo Mode)."
            )
        resp = self._request(
            "POST",
            "/triage",
            params={"use_rag": use_rag, "use_tools": use_tools, "model": model},
            json_body=alert.model_dump(mode="json"),
        )
        return TriageResponse.model_validate(resp.json())

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        verdict: str | None = None,
        source: str | None = None,
        dataset: str | None = None,
        start: str | None = None,
        end: str | None = None,
        q: str | None = None,
        needs_human: bool | None = None,
        sort_by: str = "timestamp",
        sort_order: str = "desc",
        limit: int = 50,
        offset: int = 0,
    ) -> AlertListResponse:
        """Fetch filtered, sorted, paginated alerts."""
        if self.mode == "demo":
            return self._require_demo_store().list_alerts(
                severity=severity,
                verdict=verdict,
                source=source,
                dataset=dataset,
                start=start,
                end=end,
                q=q,
                needs_human=needs_human,
                sort_by=sort_by,
                sort_order=sort_order,
                limit=limit,
                offset=offset,
            )
        resp = self._request(
            "GET",
            "/alerts",
            params={
                "severity": severity,
                "verdict": verdict,
                "source": source,
                "dataset": dataset,
                "start": start,
                "end": end,
                "q": q,
                "needs_human": needs_human,
                "sort_by": sort_by,
                "sort_order": sort_order,
                "limit": limit,
                "offset": offset,
            },
        )
        return AlertListResponse.model_validate(resp.json())

    def get_alert_detail(self, alert_id: str) -> AlertDetailResponse | None:
        """Fetch full detail for one alert, or ``None`` if absent."""
        if self.mode == "demo":
            return self._require_demo_store().get_alert_detail(alert_id)
        resp = self._request("GET", f"/alerts/{alert_id}")
        if resp.status_code == 404:
            return None
        return AlertDetailResponse.model_validate(resp.json())

    def list_history(
        self,
        *,
        severity: str | None = None,
        verdict: str | None = None,
        source: str | None = None,
        dataset: str | None = None,
        feedback_status: str | None = None,
        start: str | None = None,
        end: str | None = None,
        q: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> HistoryResponse:
        """Fetch historical triage runs with feedback status."""
        if self.mode == "demo":
            return self._require_demo_store().list_history(
                severity=severity,
                verdict=verdict,
                source=source,
                dataset=dataset,
                feedback_status=feedback_status,
                start=start,
                end=end,
                q=q,
                limit=limit,
                offset=offset,
            )
        resp = self._request(
            "GET",
            "/history",
            params={
                "severity": severity,
                "verdict": verdict,
                "source": source,
                "dataset": dataset,
                "feedback_status": feedback_status,
                "start": start,
                "end": end,
                "q": q,
                "limit": limit,
                "offset": offset,
            },
        )
        return HistoryResponse.model_validate(resp.json())

    def submit_feedback(self, payload: FeedbackCreate) -> FeedbackRecord:
        """Save analyst feedback (works against demo DB in Demo Mode or API in API Mode)."""
        if self.mode == "demo":
            saved = self._require_demo_store().save_feedback(payload, is_demo=True)
            if saved is None:
                raise ServiceError(f"Alert '{payload.alert_id}' not found in demo store")
            return saved
        resp = self._request("POST", "/feedback", json_body=payload.model_dump(mode="json"))
        if resp.status_code == 404:
            raise ServiceError(f"Alert '{payload.alert_id}' not found")
        return FeedbackRecord.model_validate(resp.json())

    def get_metrics_summary(
        self,
        *,
        start: str | None = None,
        end: str | None = None,
        source_dataset: str | None = None,
        source: str | None = None,
        severity: str | None = None,
    ) -> MetricsSummaryResponse:
        """Fetch SQL-computed dashboard aggregates."""
        if self.mode == "demo":
            return self._require_demo_store().get_metrics_summary(
                start=start,
                end=end,
                source_dataset=source_dataset,
                source=source,
                severity=severity,
            )
        resp = self._request(
            "GET",
            "/metrics/summary",
            params={
                "start": start,
                "end": end,
                "source_dataset": source_dataset,
                "source": source,
                "severity": severity,
            },
        )
        return MetricsSummaryResponse.model_validate(resp.json())


def get_service(
    *,
    mode: Literal["api", "demo"] = "demo",
    api_base_url: str | None = None,
    demo_db_path: Path | str | None = None,
    http_client: httpx.Client | None = None,
    settings: Settings | None = None,
) -> SOCService:
    """Factory helper returning a configured ``SOCService``."""
    return SOCService(
        mode=mode,
        api_base_url=api_base_url,
        demo_db_path=demo_db_path,
        http_client=http_client,
        settings=settings,
    )
