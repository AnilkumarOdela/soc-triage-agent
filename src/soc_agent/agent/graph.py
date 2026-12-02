"""
soc_agent.agent.graph
=====================
LangGraph triage pipeline:
``retrieve_context -> enrich -> reason -> validate -> route``.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal, TypedDict

from langgraph.graph import END, StateGraph
from pydantic import BaseModel, Field

from soc_agent.agent.llm import LLMClientProtocol, create_llm_client
from soc_agent.agent.prompts import PROMPT_VERSION, build_triage_prompts
from soc_agent.agent.validators import (
    ValidationOutcome,
    build_fallback_report,
    validate_triage_output,
)
from soc_agent.config import Settings, get_settings
from soc_agent.kb.retriever import AttackRetriever, RetrievedTechnique, attack_ids
from soc_agent.schemas import Alert, LabelledAlert, SourceDataset, TriageReport
from soc_agent.tools.attack_lookup import lookup_attack_technique
from soc_agent.tools.ip_reputation import IPReputationResult, check_ip_reputation
from soc_agent.tools.related_events import RelatedEventsResult, query_related_events


class AgentRun(BaseModel):
    """Complete execution trace and triage decision returned by ``run_agent``."""

    alert_id: str
    source_dataset: SourceDataset
    report: TriageReport
    retrieved_technique_ids: list[str] = Field(default_factory=list)
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    tools_returned_data: list[str] = Field(default_factory=list)
    tool_failures: list[str] = Field(default_factory=list)
    latency_ms: float = Field(default=0.0, ge=0.0)
    retries: int = Field(default=0, ge=0)
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    total_tokens: int | None = Field(default=None, ge=0)
    cache_hit: bool = False
    model: str = ""
    prompt_version: str = PROMPT_VERSION
    validation_errors: list[str] = Field(default_factory=list)
    hallucinated_technique_ids: list[str] = Field(default_factory=list)
    used_rag: bool = True
    used_tools: bool = True
    fallback_used: bool = False


class _AgentState(TypedDict):
    alert: Alert
    use_rag: bool
    use_tools: bool
    model: str | None
    retrieved_techniques: list[RetrievedTechnique]
    retrieved_technique_ids: list[str]
    related_events: RelatedEventsResult | None
    ip_reputation: IPReputationResult | None
    tool_calls: list[dict[str, Any]]
    tool_failures: list[str]
    raw_output: str
    resolved_model: str
    input_tokens: int | None
    output_tokens: int | None
    total_tokens: int | None
    cache_hits: int
    llm_calls: int
    validation_outcome: ValidationOutcome | None
    validation_errors: list[str]
    hallucinated_technique_ids: list[str]
    last_error: str | None
    retries: int
    final_report: TriageReport | None
    fallback_used: bool
    route_decision: Literal["retry", "done"]


def tool_call_returned_data(call: dict[str, Any]) -> bool:
    """Return True only when a tool call carried real information (not empty/no_signal/unavailable)."""
    if "returned_data" in call:
        return bool(call["returned_data"])
    status = call.get("status")
    if status != "ok":
        return False
    if call.get("tool") == "related_events":
        return int(call.get("total_count") or 0) > 0
    return True


def _sum_optional_tokens(current: int | None, added: int | None) -> int | None:
    if added is None:
        return current
    return (current or 0) + added


def build_triage_graph(
    *,
    llm: LLMClientProtocol,
    settings: Settings,
    valid_attack_ids: set[str],
    retriever: AttackRetriever | None = None,
    related_events_fn: Callable[..., RelatedEventsResult] = query_related_events,
    ip_reputation_fn: Callable[..., IPReputationResult] = check_ip_reputation,
    attack_lookup_fn: Callable[..., Any] = lookup_attack_technique,
    rag_k: int = 3,
    max_validation_retries: int = 1,
    events_db_path: Path | str | None = None,
    stix_path: Path | str | None = None,
):
    """Compile and return the 5-node LangGraph alert-triage workflow."""
    resolved_retriever = retriever

    def retrieve_context(state: _AgentState) -> dict[str, Any]:
        if not state["use_rag"]:
            return {"retrieved_techniques": [], "retrieved_technique_ids": []}
        active_retriever = resolved_retriever or AttackRetriever(
            persist_dir=settings.chroma_persist_dir,
            collection_name=settings.chroma_collection,
            model_name=settings.embedding_model,
            stix_path=stix_path or settings.kb_stix_path,
            ids_cache_path=settings.kb_ids_cache_path,
        )
        techniques = active_retriever.retrieve(state["alert"], k=rag_k)
        return {
            "retrieved_techniques": techniques,
            "retrieved_technique_ids": [t.id for t in techniques],
        }

    def enrich(state: _AgentState) -> dict[str, Any]:
        if not state["use_tools"]:
            return {
                "related_events": None,
                "ip_reputation": None,
                "tool_calls": [],
                "tool_failures": [],
            }

        alert = state["alert"]
        tool_calls: list[dict[str, Any]] = []
        tool_failures: list[str] = []

        # 1. Related events in SQLite (strictly earlier alerts from the same dataset)
        rel = related_events_fn(
            alert.src_ip,
            alert.timestamp,
            source_dataset=alert.source_dataset,
            exclude_alert_id=alert.id,
            db_path=events_db_path if events_db_path is not None else settings.events_db_path,
        )
        rel_returned_data = rel.status == "ok" and rel.total_count > 0
        tool_calls.append(
            {
                "tool": "related_events",
                "status": rel.status,
                "total_count": rel.total_count,
                "returned_data": rel_returned_data,
                "error": rel.error,
            }
        )
        if rel.status == "unavailable":
            tool_failures.append(f"related_events: {rel.error or 'unavailable'}")

        # 2. IP reputation (AbuseIPDB or static blocklist)
        ip_rep = ip_reputation_fn(alert.src_ip)
        ip_returned_data = ip_rep.status == "ok"
        tool_calls.append(
            {
                "tool": "ip_reputation",
                "status": ip_rep.status,
                "source": ip_rep.source,
                "is_malicious": ip_rep.is_malicious,
                "cached": ip_rep.cached,
                "returned_data": ip_returned_data,
                "error": ip_rep.error,
            }
        )
        if ip_rep.status == "unavailable":
            tool_failures.append(f"ip_reputation: {ip_rep.error or 'unavailable'}")

        # 3. ATT&CK lookup on top retrieved candidate (if RAG provided one)
        if state["retrieved_techniques"]:
            top_id = state["retrieved_techniques"][0].id
            lookup = attack_lookup_fn(
                top_id,
                stix_path=stix_path if stix_path is not None else settings.kb_stix_path,
            )
            lookup_returned_data = lookup.status == "ok"
            tool_calls.append(
                {
                    "tool": "attack_lookup",
                    "technique_id": top_id,
                    "status": lookup.status,
                    "returned_data": lookup_returned_data,
                    "error": lookup.error,
                }
            )
            if lookup.status == "unavailable":
                tool_failures.append(f"attack_lookup: {lookup.error or 'unavailable'}")

        return {
            "related_events": rel,
            "ip_reputation": ip_rep,
            "tool_calls": tool_calls,
            "tool_failures": tool_failures,
        }

    def reason(state: _AgentState) -> dict[str, Any]:
        sys_prompt, user_prompt = build_triage_prompts(
            state["alert"],
            confidence_threshold=settings.confidence_threshold,
            kb_techniques=state["retrieved_techniques"] if state["use_rag"] else None,
            related_events=state["related_events"] if state["use_tools"] else None,
            ip_reputation=state["ip_reputation"] if state["use_tools"] else None,
            retry_error=state["last_error"],
        )
        resp = llm.complete(sys_prompt, user_prompt, model=state["model"])
        return {
            "raw_output": resp.text,
            "resolved_model": resp.model,
            "input_tokens": _sum_optional_tokens(state["input_tokens"], resp.input_tokens),
            "output_tokens": _sum_optional_tokens(state["output_tokens"], resp.output_tokens),
            "total_tokens": _sum_optional_tokens(state["total_tokens"], resp.total_tokens),
            "cache_hits": state["cache_hits"] + (1 if resp.cache_hit else 0),
            "llm_calls": state["llm_calls"] + 1,
        }

    def validate(state: _AgentState) -> dict[str, Any]:
        outcome = validate_triage_output(
            state["raw_output"],
            alert=state["alert"],
            valid_attack_ids=valid_attack_ids,
            confidence_threshold=settings.confidence_threshold,
        )
        errors = list(state["validation_errors"])
        hallucinated = list(state["hallucinated_technique_ids"])
        if not outcome.is_valid and outcome.error:
            errors.append(outcome.error)
        if outcome.hallucinated_technique_id:
            hallucinated.append(outcome.hallucinated_technique_id)
        return {
            "validation_outcome": outcome,
            "validation_errors": errors,
            "hallucinated_technique_ids": hallucinated,
            "last_error": outcome.error if not outcome.is_valid else None,
        }

    def route(state: _AgentState) -> dict[str, Any]:
        outcome = state["validation_outcome"]
        if outcome is not None and outcome.is_valid and outcome.report is not None:
            return {
                "final_report": outcome.report,
                "fallback_used": False,
                "route_decision": "done",
            }
        if state["retries"] < max_validation_retries:
            return {
                "retries": state["retries"] + 1,
                "route_decision": "retry",
            }
        fallback = build_fallback_report(
            state["alert"],
            validation_errors=state["validation_errors"],
        )
        return {
            "final_report": fallback,
            "fallback_used": True,
            "route_decision": "done",
        }

    graph = StateGraph(_AgentState)
    graph.add_node("retrieve_context", retrieve_context)
    graph.add_node("enrich", enrich)
    graph.add_node("reason", reason)
    graph.add_node("validate", validate)
    graph.add_node("route", route)

    graph.set_entry_point("retrieve_context")
    graph.add_edge("retrieve_context", "enrich")
    graph.add_edge("enrich", "reason")
    graph.add_edge("reason", "validate")
    graph.add_edge("validate", "route")
    graph.add_conditional_edges(
        "route",
        lambda s: s["route_decision"],
        {"retry": "reason", "done": END},
    )
    return graph.compile()


def run_agent(
    alert: Alert | LabelledAlert,
    *,
    use_rag: bool = True,
    use_tools: bool = True,
    model: str | None = None,
    llm: LLMClientProtocol | None = None,
    retriever: AttackRetriever | None = None,
    valid_attack_ids: set[str] | None = None,
    settings: Settings | None = None,
    related_events_fn: Callable[..., RelatedEventsResult] = query_related_events,
    ip_reputation_fn: Callable[..., IPReputationResult] = check_ip_reputation,
    attack_lookup_fn: Callable[..., Any] = lookup_attack_technique,
    events_db_path: Path | str | None = None,
    stix_path: Path | str | None = None,
    rag_k: int = 3,
    max_validation_retries: int = 1,
) -> AgentRun:
    """
    Run the LangGraph triage pipeline for a single ``Alert`` and return an ``AgentRun``.

    When ``alert`` is a ``LabelledAlert``, only the inner ``Alert`` is used and
    gold-label fields are stripped before prompt construction.
    """
    base_alert = alert.alert if isinstance(alert, LabelledAlert) else alert
    resolved_settings = settings or get_settings()
    resolved_llm = llm or create_llm_client(settings=resolved_settings)
    resolved_ids = (
        valid_attack_ids
        if valid_attack_ids is not None
        else attack_ids(
            stix_path=stix_path or resolved_settings.kb_stix_path,
            cache_path=resolved_settings.kb_ids_cache_path,
        )
    )

    compiled = build_triage_graph(
        llm=resolved_llm,
        settings=resolved_settings,
        valid_attack_ids=resolved_ids,
        retriever=retriever,
        related_events_fn=related_events_fn,
        ip_reputation_fn=ip_reputation_fn,
        attack_lookup_fn=attack_lookup_fn,
        rag_k=rag_k,
        max_validation_retries=max_validation_retries,
        events_db_path=events_db_path,
        stix_path=stix_path,
    )

    initial_state: _AgentState = {
        "alert": base_alert,
        "use_rag": use_rag,
        "use_tools": use_tools,
        "model": model,
        "retrieved_techniques": [],
        "retrieved_technique_ids": [],
        "related_events": None,
        "ip_reputation": None,
        "tool_calls": [],
        "tool_failures": [],
        "raw_output": "",
        "resolved_model": model or "",
        "input_tokens": None,
        "output_tokens": None,
        "total_tokens": None,
        "cache_hits": 0,
        "llm_calls": 0,
        "validation_outcome": None,
        "validation_errors": [],
        "hallucinated_technique_ids": [],
        "last_error": None,
        "retries": 0,
        "final_report": None,
        "fallback_used": False,
        "route_decision": "done",
    }

    started = time.monotonic()
    final_state = compiled.invoke(initial_state)
    elapsed_ms = max(0.0, (time.monotonic() - started) * 1000.0)

    final_report = final_state["final_report"]
    if final_report is None:
        final_report = build_fallback_report(
            base_alert, validation_errors=final_state["validation_errors"]
        )

    llm_calls = final_state["llm_calls"]
    all_cached = llm_calls > 0 and final_state["cache_hits"] == llm_calls

    return AgentRun(
        alert_id=base_alert.id,
        source_dataset=base_alert.source_dataset,
        report=final_report,
        retrieved_technique_ids=final_state["retrieved_technique_ids"],
        tool_calls=final_state["tool_calls"],
        tools_returned_data=[
            str(call["tool"])
            for call in final_state["tool_calls"]
            if tool_call_returned_data(call)
        ],
        tool_failures=final_state["tool_failures"],
        latency_ms=round(elapsed_ms, 3),
        retries=final_state["retries"],
        input_tokens=final_state["input_tokens"],
        output_tokens=final_state["output_tokens"],
        total_tokens=final_state["total_tokens"],
        cache_hit=all_cached,
        model=final_state["resolved_model"],
        prompt_version=PROMPT_VERSION,
        validation_errors=final_state["validation_errors"],
        hallucinated_technique_ids=final_state["hallucinated_technique_ids"],
        used_rag=use_rag,
        used_tools=use_tools,
        fallback_used=final_state["fallback_used"],
    )
