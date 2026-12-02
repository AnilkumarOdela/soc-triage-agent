"""
soc_agent.api.main
==================
FastAPI backend for alert triage, alert queue querying, history, analyst
feedback, and SQL-aggregated operational/threat metrics.

Security:
- Never executes any remediation action (recommendations only).
- Rejects oversized request bodies (HTTP 413) and oversized alert fields (422).
- Uses parameterized SQL queries in ``SOCStore``.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any, Literal

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from soc_agent.agent.graph import run_agent
from soc_agent.agent.llm import LLMClientProtocol, LLMError, create_llm_client
from soc_agent.agent.prompts import PROMPT_VERSION
from soc_agent.config import Settings, get_settings
from soc_agent.kb.retriever import AttackRetriever, attack_ids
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
from soc_agent.tools.attack_lookup import lookup_attack_technique
from soc_agent.tools.ip_reputation import IPReputationResult, check_ip_reputation
from soc_agent.tools.related_events import RelatedEventsResult, query_related_events

MAX_ALERT_ID_LEN = 128
MAX_ALERT_RAW_LEN = 16000
MAX_ALERT_HOST_LEN = 255
MAX_ALERT_USER_LEN = 255
MAX_ALERT_IP_LEN = 64
MAX_ALERT_FEATURES_KEYS = 100


def _validate_alert_bounds(alert: Alert) -> None:
    if not alert.id or len(alert.id) > MAX_ALERT_ID_LEN:
        raise HTTPException(status_code=422, detail="Alert id length out of bounds")
    if len(alert.raw) > MAX_ALERT_RAW_LEN:
        raise HTTPException(
            status_code=413,
            detail=f"Alert raw payload exceeds {MAX_ALERT_RAW_LEN} characters",
        )
    if len(alert.host) > MAX_ALERT_HOST_LEN:
        raise HTTPException(status_code=422, detail="Alert host exceeds maximum length")
    if len(alert.src_ip) > MAX_ALERT_IP_LEN or (
        alert.dst_ip is not None and len(alert.dst_ip) > MAX_ALERT_IP_LEN
    ):
        raise HTTPException(status_code=422, detail="Alert IP exceeds maximum length")
    if alert.user is not None and len(alert.user) > MAX_ALERT_USER_LEN:
        raise HTTPException(status_code=422, detail="Alert user exceeds maximum length")
    if len(alert.features) > MAX_ALERT_FEATURES_KEYS:
        raise HTTPException(status_code=422, detail="Alert features map has too many keys")


def create_app(
    *,
    settings: Settings | None = None,
    store: SOCStore | None = None,
    llm: LLMClientProtocol | None = None,
    retriever: AttackRetriever | None = None,
    valid_attack_ids: set[str] | None = None,
    related_events_fn: Callable[..., RelatedEventsResult] = query_related_events,
    ip_reputation_fn: Callable[..., IPReputationResult] = check_ip_reputation,
    attack_lookup_fn: Callable[..., Any] = lookup_attack_technique,
    max_body_bytes: int | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    resolved_settings = settings or get_settings()
    resolved_store = store or SOCStore(resolved_settings.events_db_path)
    body_limit = max_body_bytes if max_body_bytes is not None else resolved_settings.api_max_body_bytes

    runtime_cache: dict[str, Any] = {
        "llm": llm,
        "retriever": retriever,
        "attack_ids": valid_attack_ids,
    }

    app = FastAPI(
        title="SOC Alert-Triage Agent API",
        version="0.1.0",
        description="REST API for automated SOC alert triage, queue filtering, feedback, and metrics.",
    )

    @app.middleware("http")
    async def reject_oversized_requests(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > body_limit:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Request payload exceeds {body_limit} bytes"},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header"},
                )
        if request.method in ("POST", "PUT", "PATCH"):
            body = await request.body()
            if len(body) > body_limit:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Request payload exceeds {body_limit} bytes"},
                )
        return await call_next(request)

    def _get_llm() -> LLMClientProtocol:
        if runtime_cache["llm"] is None:
            runtime_cache["llm"] = create_llm_client(settings=resolved_settings)
        return runtime_cache["llm"]

    def _get_attack_ids() -> set[str]:
        if runtime_cache["attack_ids"] is None:
            runtime_cache["attack_ids"] = attack_ids(
                stix_path=resolved_settings.kb_stix_path,
                cache_path=resolved_settings.kb_ids_cache_path,
            )
        return runtime_cache["attack_ids"]

    def _get_retriever() -> AttackRetriever:
        if runtime_cache["retriever"] is None:
            runtime_cache["retriever"] = AttackRetriever(
                persist_dir=resolved_settings.chroma_persist_dir,
                collection_name=resolved_settings.chroma_collection,
                model_name=resolved_settings.embedding_model,
                stix_path=resolved_settings.kb_stix_path,
                ids_cache_path=resolved_settings.kb_ids_cache_path,
            )
        return runtime_cache["retriever"]

    @app.get("/health")
    def health() -> dict[str, Any]:
        model_name = (
            resolved_settings.ollama_model
            if resolved_settings.llm_backend == "ollama"
            else resolved_settings.gemini_model
        )
        summary = resolved_store.get_metrics_summary()
        return {
            "status": "ok",
            "db_path": str(resolved_store.db_path),
            "backend": resolved_settings.llm_backend,
            "model": model_name or "",
            "prompt_version": PROMPT_VERSION,
            "total_alerts": summary.total_alerts,
            "is_demo": summary.is_demo,
        }

    @app.post("/triage", response_model=TriageResponse)
    def post_triage(
        alert: Alert,
        use_rag: bool = Query(default=True),
        use_tools: bool = Query(default=True),
        model: str | None = Query(default=None),
    ) -> TriageResponse:
        _validate_alert_bounds(alert)
        try:
            active_llm = _get_llm()
            active_ids = _get_attack_ids()
            active_retriever = _get_retriever() if use_rag else None
            agent_run = run_agent(
                alert,
                use_rag=use_rag,
                use_tools=use_tools,
                model=model,
                llm=active_llm,
                retriever=active_retriever,
                valid_attack_ids=active_ids,
                settings=resolved_settings,
                related_events_fn=related_events_fn,
                ip_reputation_fn=ip_reputation_fn,
                attack_lookup_fn=attack_lookup_fn,
                events_db_path=resolved_store.db_path,
            )
        except LLMError as exc:
            raise HTTPException(status_code=503, detail=f"LLM service unavailable: {exc}") from exc

        run_record = resolved_store.save_triage(alert, agent_run, is_demo=False)
        return TriageResponse(
            alert=alert,
            report=agent_run.report,
            run=run_record,
            is_demo=False,
        )

    @app.get("/alerts", response_model=AlertListResponse)
    def get_alerts(
        severity: str | None = Query(default=None),
        verdict: str | None = Query(default=None),
        source: str | None = Query(default=None),
        dataset: str | None = Query(default=None),
        source_dataset: str | None = Query(default=None),
        start: str | None = Query(default=None),
        end: str | None = Query(default=None),
        q: str | None = Query(default=None, max_length=256),
        needs_human: bool | None = Query(default=None),
        sort_by: Literal[
            "timestamp", "created_at", "confidence", "verdict", "source_dataset", "severity"
        ] = Query(default="timestamp"),
        sort_order: Literal["asc", "desc"] = Query(default="desc"),
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> AlertListResponse:
        resolved_dataset = dataset or source_dataset
        return resolved_store.list_alerts(
            severity=severity,
            verdict=verdict,
            source=source,
            dataset=resolved_dataset,
            start=start,
            end=end,
            q=q,
            needs_human=needs_human,
            sort_by=sort_by,
            sort_order=sort_order,
            limit=limit,
            offset=offset,
        )

    @app.get("/alerts/{alert_id}", response_model=AlertDetailResponse)
    def get_alert_detail(alert_id: str) -> AlertDetailResponse:
        detail = resolved_store.get_alert_detail(alert_id)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found")
        return detail

    @app.get("/history", response_model=HistoryResponse)
    def get_history(
        severity: str | None = Query(default=None),
        verdict: str | None = Query(default=None),
        source: str | None = Query(default=None),
        dataset: str | None = Query(default=None),
        source_dataset: str | None = Query(default=None),
        feedback_status: str | None = Query(default=None),
        start: str | None = Query(default=None),
        end: str | None = Query(default=None),
        q: str | None = Query(default=None, max_length=256),
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> HistoryResponse:
        resolved_dataset = dataset or source_dataset
        return resolved_store.list_history(
            severity=severity,
            verdict=verdict,
            source=source,
            dataset=resolved_dataset,
            feedback_status=feedback_status,
            start=start,
            end=end,
            q=q,
            limit=limit,
            offset=offset,
        )

    @app.post("/feedback", response_model=FeedbackRecord)
    def post_feedback(payload: FeedbackCreate) -> FeedbackRecord:
        saved = resolved_store.save_feedback(payload)
        if saved is None:
            raise HTTPException(status_code=404, detail=f"Alert '{payload.alert_id}' not found")
        return saved

    @app.get("/metrics/summary", response_model=MetricsSummaryResponse)
    def get_metrics_summary(
        start: str | None = Query(default=None),
        end: str | None = Query(default=None),
        source_dataset: str | None = Query(default=None),
        dataset: str | None = Query(default=None),
        source: str | None = Query(default=None),
        severity: str | None = Query(default=None),
    ) -> MetricsSummaryResponse:
        resolved_dataset = source_dataset or dataset
        return resolved_store.get_metrics_summary(
            start=start,
            end=end,
            source_dataset=resolved_dataset,
            source=source,
            severity=severity,
        )

    return app


app = create_app()


def main() -> None:
    """Run the FastAPI server bound to ``API_HOST`` and ``API_PORT``."""
    settings = get_settings()
    uvicorn.run(
        "soc_agent.api.main:app",
        host=settings.api_host,
        port=settings.api_port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
