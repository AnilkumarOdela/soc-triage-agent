"""
soc_agent.agent.run
===================
Resumable batch runner CLI for triaging JSONL alerts with the LangGraph agent.

Usage:
    python -m soc_agent.agent.run --input data/labelled/dev.jsonl --out runs/dev.jsonl --model gemini-2.5-flash --limit 10
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Literal

from pydantic import BaseModel
from tqdm import tqdm

from soc_agent.agent.graph import AgentRun, run_agent
from soc_agent.agent.llm import LLMClientProtocol, LLMError, create_llm_client
from soc_agent.config import Settings, get_settings
from soc_agent.kb.retriever import AttackRetriever, attack_ids
from soc_agent.schemas import Alert, LabelledAlert
from soc_agent.tools.related_events import upsert_alert_events


class BatchSummary(BaseModel):
    """Summary counters for a batch triage run."""

    total_loaded: int
    skipped_done: int
    processed: int
    fallbacks: int
    cache_hits: int
    stopped_early: bool = False
    error: str | None = None


def load_alerts_jsonl(input_path: Path | str, *, limit: int | None = None) -> list[Alert]:
    """
    Load ``Alert`` objects from a JSONL file containing either ``Alert`` or
    ``LabelledAlert`` records (unwrapping ``.alert`` without retaining gold labels).
    """
    path = Path(input_path)
    if not path.exists():
        raise FileNotFoundError(f"Input JSONL not found: {path}")

    alerts: list[Alert] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            data = json.loads(stripped)
            if isinstance(data, dict) and "alert" in data:
                record = LabelledAlert.model_validate(data)
                alerts.append(record.alert)
            else:
                alerts.append(Alert.model_validate(data))
            if limit is not None and len(alerts) >= limit:
                break
    return alerts


def load_completed_alert_ids(out_path: Path | str) -> set[str]:
    """Read already-completed ``alert_id`` values from an existing output JSONL file."""
    path = Path(out_path)
    if not path.exists():
        return set()

    done: set[str] = set()
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and isinstance(obj.get("alert_id"), str) and obj["alert_id"]:
                done.add(obj["alert_id"])
    return done


def run_batch(
    *,
    input_path: Path | str,
    out_path: Path | str,
    model: str | None = None,
    limit: int | None = None,
    use_rag: bool = True,
    use_tools: bool = True,
    backend: Literal["gemini", "ollama"] | None = None,
    llm: LLMClientProtocol | None = None,
    retriever: AttackRetriever | None = None,
    valid_attack_ids: set[str] | None = None,
    settings: Settings | None = None,
    events_db_path: Path | str | None = None,
    show_progress: bool = True,
) -> BatchSummary:
    """
    Run the triage agent over alerts in ``input_path`` and append resumable
    ``AgentRun`` JSON lines to ``out_path``.
    """
    resolved_settings = settings or get_settings()
    resolved_llm = llm or create_llm_client(backend=backend, settings=resolved_settings)
    all_alerts = load_alerts_jsonl(input_path)
    alerts = all_alerts[:limit] if limit is not None else all_alerts
    done_ids = load_completed_alert_ids(out_path)

    resolved_events_db = (
        Path(events_db_path) if events_db_path is not None else resolved_settings.events_db_path
    )
    if use_tools and all_alerts:
        # Index unwrapped Alert metadata/features only (no gold labels);
        # query_related_events strictly restricts lookups to ts < alert.timestamp
        # within the same source_dataset.
        upsert_alert_events(resolved_events_db, all_alerts)

    pending = [a for a in alerts if a.id not in done_ids]
    skipped = len(alerts) - len(pending)

    out_file = Path(out_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    resolved_ids = (
        valid_attack_ids
        if valid_attack_ids is not None
        else attack_ids(
            stix_path=resolved_settings.kb_stix_path,
            cache_path=resolved_settings.kb_ids_cache_path,
        )
    )
    resolved_retriever = retriever
    if use_rag and resolved_retriever is None:
        resolved_retriever = AttackRetriever(
            persist_dir=resolved_settings.chroma_persist_dir,
            collection_name=resolved_settings.chroma_collection,
            model_name=resolved_settings.embedding_model,
            stix_path=resolved_settings.kb_stix_path,
            ids_cache_path=resolved_settings.kb_ids_cache_path,
        )

    processed = 0
    fallbacks = 0
    cache_hits = 0
    stopped_early = False
    error_msg: str | None = None

    iterator = tqdm(
        pending,
        desc="Triaging alerts",
        unit="alert",
        disable=not show_progress,
    )

    with out_file.open("a", encoding="utf-8") as fh:
        for alert in iterator:
            try:
                run_result: AgentRun = run_agent(
                    alert,
                    use_rag=use_rag,
                    use_tools=use_tools,
                    model=model,
                    llm=resolved_llm,
                    retriever=resolved_retriever,
                    valid_attack_ids=resolved_ids,
                    settings=resolved_settings,
                    events_db_path=resolved_events_db,
                )
            except LLMError as exc:
                stopped_early = True
                error_msg = str(exc)
                break

            fh.write(run_result.model_dump_json() + "\n")
            fh.flush()
            os.fsync(fh.fileno())

            processed += 1
            if run_result.fallback_used:
                fallbacks += 1
            if run_result.cache_hit:
                cache_hits += 1

    return BatchSummary(
        total_loaded=len(alerts),
        skipped_done=skipped,
        processed=processed,
        fallbacks=fallbacks,
        cache_hits=cache_hits,
        stopped_early=stopped_early,
        error=error_msg,
    )


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for ``python -m soc_agent.agent.run``."""
    parser = argparse.ArgumentParser(
        prog="python -m soc_agent.agent.run",
        description="Run the LangGraph SOC triage agent over a JSONL alert file (resumable).",
    )
    parser.add_argument("--input", required=True, help="Input JSONL path (Alert or LabelledAlert).")
    parser.add_argument("--out", required=True, help="Output JSONL path for AgentRun records.")
    parser.add_argument("--model", default=None, help="Optional LLM model override (or 'alt').")
    parser.add_argument("--limit", type=int, default=None, help="Maximum input alerts to read.")
    parser.add_argument("--backend", choices=["gemini", "ollama"], default=None)
    parser.add_argument("--no-rag", action="store_true", help="Disable MITRE ATT&CK RAG retrieval.")
    parser.add_argument("--no-tools", action="store_true", help="Disable enrichment tools.")
    parser.add_argument("--quiet", action="store_true", help="Disable tqdm progress bar.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 on completion or 2 on early quota/LLM stop."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    summary = run_batch(
        input_path=args.input,
        out_path=args.out,
        model=args.model,
        limit=args.limit,
        use_rag=not args.no_rag,
        use_tools=not args.no_tools,
        backend=args.backend,
        show_progress=not args.quiet,
    )
    print(
        f"loaded={summary.total_loaded} skipped={summary.skipped_done} "
        f"processed={summary.processed} fallbacks={summary.fallbacks} "
        f"cache_hits={summary.cache_hits}"
    )
    if summary.stopped_early:
        print(f"Stopped early (progress saved, resume safe): {summary.error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
