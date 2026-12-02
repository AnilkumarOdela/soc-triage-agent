"""
soc_agent.store.db
==================
SQLite persistence for alerts, triage runs, analyst feedback, and pure-SQL
dashboard aggregations. Shares the ``alerts`` table with ``related_events``.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from soc_agent.agent.graph import AgentRun, tool_call_returned_data
from soc_agent.schemas import (
    AgreementByVerdict,
    Alert,
    AlertDetailResponse,
    AlertListItem,
    AlertListResponse,
    ConfidenceBin,
    FeedbackCreate,
    FeedbackRecord,
    HistoryItem,
    HistoryResponse,
    MetricsSummaryResponse,
    MitreTechnique,
    NameCount,
    NeedsHumanTimePoint,
    Severity,
    SeverityTimePoint,
    SourceDataset,
    SourceIPCount,
    TechniqueCount,
    TechniqueDayPoint,
    TriageReport,
    TriageRunRecord,
)
from soc_agent.tools.related_events import RelatedEventsResult, query_related_events

# Indicative USD per 1M tokens for operational cost tracking (0.0 for cached/local).
_MODEL_PRICING_PER_M: dict[str, tuple[float, float]] = {
    "gemini-2.5-flash": (0.15, 0.60),
    "gemini-2.5-flash-lite": (0.075, 0.30),
    "gemini-3.5-flash-lite": (0.075, 0.30),
    "gemini-3.8-flash": (0.15, 0.60),
    "gemma": (0.0, 0.0),
    "ollama": (0.0, 0.0),
    "fake-llm": (0.0, 0.0),
}

_ALERT_SORT_SQL: dict[str, str] = {
    "timestamp": "a.timestamp",
    "created_at": "COALESCE(r.created_at, a.created_at)",
    "confidence": "COALESCE(r.confidence, -1.0)",
    "verdict": "COALESCE(r.verdict, '')",
    "source_dataset": "a.source_dataset",
    "severity": (
        "CASE COALESCE(r.severity, '') "
        "WHEN 'critical' THEN 4 "
        "WHEN 'high' THEN 3 "
        "WHEN 'medium' THEN 2 "
        "WHEN 'low' THEN 1 "
        "ELSE 0 END"
    ),
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ensure_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def estimate_cost_usd(
    model: str,
    input_tokens: int | None,
    output_tokens: int | None,
    *,
    cache_hit: bool = False,
) -> float:
    """Estimate run cost in USD from token counts and model family."""
    if cache_hit or (input_tokens is None and output_tokens is None):
        return 0.0
    norm = model.strip().lower()
    in_rate, out_rate = (0.15, 0.60)
    for prefix, rates in _MODEL_PRICING_PER_M.items():
        if prefix in norm:
            in_rate, out_rate = rates
            break
    in_tok = max(0, int(input_tokens or 0))
    out_tok = max(0, int(output_tokens or 0))
    cost = (in_tok / 1_000_000.0) * in_rate + (out_tok / 1_000_000.0) * out_rate
    return round(cost, 8)


def init_db(db_path: Path | str) -> Path:
    """Create ``alerts``, ``triage_runs``, and ``feedback`` tables plus indexes."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(path), timeout=10.0) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                source_dataset TEXT NOT NULL,
                host TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT,
                user TEXT,
                event_type TEXT NOT NULL,
                raw TEXT NOT NULL DEFAULT '',
                features_json TEXT NOT NULL DEFAULT '{}',
                is_demo INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT ''
            )
            """
        )
        existing_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
        }
        migrations = (
            ("raw", "TEXT NOT NULL DEFAULT ''"),
            ("features_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("is_demo", "INTEGER NOT NULL DEFAULT 0"),
            ("created_at", "TEXT NOT NULL DEFAULT ''"),
        )
        for col_name, col_def in migrations:
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_def}")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS triage_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL UNIQUE,
                alert_id TEXT NOT NULL,
                source_dataset TEXT NOT NULL,
                created_at TEXT NOT NULL,
                verdict TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL NOT NULL,
                mitre_technique_id TEXT,
                mitre_technique_name TEXT,
                reasoning TEXT NOT NULL,
                evidence_json TEXT NOT NULL DEFAULT '[]',
                recommended_actions_json TEXT NOT NULL DEFAULT '[]',
                needs_human INTEGER NOT NULL DEFAULT 0,
                retrieved_technique_ids_json TEXT NOT NULL DEFAULT '[]',
                tool_calls_json TEXT NOT NULL DEFAULT '[]',
                tools_returned_data_json TEXT NOT NULL DEFAULT '[]',
                tool_failures_json TEXT NOT NULL DEFAULT '[]',
                tool_call_count INTEGER NOT NULL DEFAULT 0,
                tool_failure_count INTEGER NOT NULL DEFAULT 0,
                latency_ms REAL NOT NULL DEFAULT 0.0,
                retries INTEGER NOT NULL DEFAULT 0,
                validation_error_count INTEGER NOT NULL DEFAULT 0,
                validation_errors_json TEXT NOT NULL DEFAULT '[]',
                hallucinated_count INTEGER NOT NULL DEFAULT 0,
                hallucinated_technique_ids_json TEXT NOT NULL DEFAULT '[]',
                input_tokens INTEGER,
                output_tokens INTEGER,
                total_tokens INTEGER,
                cost_usd REAL NOT NULL DEFAULT 0.0,
                cache_hit INTEGER NOT NULL DEFAULT 0,
                model TEXT NOT NULL DEFAULT '',
                prompt_version TEXT NOT NULL DEFAULT '',
                used_rag INTEGER NOT NULL DEFAULT 1,
                used_tools INTEGER NOT NULL DEFAULT 1,
                fallback_used INTEGER NOT NULL DEFAULT 0,
                is_demo INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (alert_id) REFERENCES alerts(id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL,
                decision TEXT NOT NULL CHECK (decision IN ('accept', 'reject')),
                comment TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                is_demo INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (alert_id) REFERENCES alerts(id)
            )
            """
        )

        # Required indexes on timestamp, severity, verdict, source_dataset + lookup keys.
        indexes = (
            "CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts (timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_alerts_source_dataset ON alerts (source_dataset)",
            "CREATE INDEX IF NOT EXISTS idx_alerts_src_ip_ts ON alerts (src_ip, timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_alerts_src_ip_ds_ts ON alerts (src_ip, source_dataset, timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_triage_runs_alert_id ON triage_runs (alert_id, id DESC)",
            "CREATE INDEX IF NOT EXISTS idx_triage_runs_severity ON triage_runs (severity)",
            "CREATE INDEX IF NOT EXISTS idx_triage_runs_verdict ON triage_runs (verdict)",
            "CREATE INDEX IF NOT EXISTS idx_triage_runs_source_dataset ON triage_runs (source_dataset)",
            "CREATE INDEX IF NOT EXISTS idx_triage_runs_created_at ON triage_runs (created_at)",
            "CREATE INDEX IF NOT EXISTS idx_feedback_alert_id ON feedback (alert_id, id DESC)",
        )
        for sql in indexes:
            conn.execute(sql)
        conn.commit()
    return path


class SOCStore:
    """SQLite store for alerts, triage runs, feedback, and SQL aggregations."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = init_db(db_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def query_related_events(
        self,
        src_ip: str,
        reference_time: datetime,
        *,
        source_dataset: SourceDataset | str | None = None,
        window_minutes: int = 30,
        lookahead_minutes: int = 0,
        exclude_alert_id: str | None = None,
        limit: int = 20,
    ) -> RelatedEventsResult:
        """Query the shared ``alerts`` table for related events."""
        return query_related_events(
            src_ip,
            reference_time,
            source_dataset=source_dataset,
            window_minutes=window_minutes,
            lookahead_minutes=lookahead_minutes,
            exclude_alert_id=exclude_alert_id,
            db_path=self.db_path,
            limit=limit,
        )

    def upsert_alert(
        self,
        alert: Alert,
        *,
        is_demo: bool = False,
        created_at: str | None = None,
    ) -> None:
        """Insert or update an ``Alert`` row in ``alerts``."""
        ts_iso = _ensure_utc_iso(alert.timestamp)
        created = created_at or _utc_now_iso()
        features_json = json.dumps(alert.features or {}, ensure_ascii=False)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO alerts (
                    id, timestamp, source, source_dataset, host, src_ip,
                    dst_ip, user, event_type, raw, features_json, is_demo, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    timestamp = excluded.timestamp,
                    source = excluded.source,
                    source_dataset = excluded.source_dataset,
                    host = excluded.host,
                    src_ip = excluded.src_ip,
                    dst_ip = excluded.dst_ip,
                    user = excluded.user,
                    event_type = excluded.event_type,
                    raw = excluded.raw,
                    features_json = excluded.features_json,
                    is_demo = excluded.is_demo
                """,
                (
                    alert.id,
                    ts_iso,
                    alert.source,
                    alert.source_dataset,
                    alert.host,
                    alert.src_ip,
                    alert.dst_ip,
                    alert.user,
                    alert.event_type,
                    alert.raw,
                    features_json,
                    1 if is_demo else 0,
                    created,
                ),
            )
            conn.commit()

    def save_triage(
        self,
        alert: Alert,
        agent_run: AgentRun,
        *,
        is_demo: bool = False,
        created_at: str | None = None,
        run_id: str | None = None,
        cost_usd: float | None = None,
    ) -> TriageRunRecord:
        """Persist an ``Alert`` and its ``AgentRun`` + ``TriageReport`` in one transaction."""
        ts_iso = _ensure_utc_iso(alert.timestamp)
        created = created_at or _utc_now_iso()
        resolved_run_id = run_id or uuid.uuid4().hex[:24]
        features_json = json.dumps(alert.features or {}, ensure_ascii=False)
        report = agent_run.report
        tech_id = report.mitre_technique.id if report.mitre_technique else None
        tech_name = report.mitre_technique.name if report.mitre_technique else None

        returned_data_tools = list(agent_run.tools_returned_data) or [
            str(call.get("tool"))
            for call in agent_run.tool_calls
            if tool_call_returned_data(call)
        ]
        resolved_cost = (
            float(cost_usd)
            if cost_usd is not None
            else estimate_cost_usd(
                agent_run.model,
                agent_run.input_tokens,
                agent_run.output_tokens,
                cache_hit=agent_run.cache_hit,
            )
        )

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO alerts (
                    id, timestamp, source, source_dataset, host, src_ip,
                    dst_ip, user, event_type, raw, features_json, is_demo, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    timestamp = excluded.timestamp,
                    source = excluded.source,
                    source_dataset = excluded.source_dataset,
                    host = excluded.host,
                    src_ip = excluded.src_ip,
                    dst_ip = excluded.dst_ip,
                    user = excluded.user,
                    event_type = excluded.event_type,
                    raw = excluded.raw,
                    features_json = excluded.features_json,
                    is_demo = excluded.is_demo
                """,
                (
                    alert.id,
                    ts_iso,
                    alert.source,
                    alert.source_dataset,
                    alert.host,
                    alert.src_ip,
                    alert.dst_ip,
                    alert.user,
                    alert.event_type,
                    alert.raw,
                    features_json,
                    1 if is_demo else 0,
                    created,
                ),
            )
            conn.execute(
                """
                INSERT INTO triage_runs (
                    run_id, alert_id, source_dataset, created_at, verdict, severity,
                    confidence, mitre_technique_id, mitre_technique_name, reasoning,
                    evidence_json, recommended_actions_json, needs_human,
                    retrieved_technique_ids_json, tool_calls_json, tools_returned_data_json,
                    tool_failures_json, tool_call_count, tool_failure_count,
                    latency_ms, retries, validation_error_count, validation_errors_json,
                    hallucinated_count, hallucinated_technique_ids_json,
                    input_tokens, output_tokens, total_tokens, cost_usd, cache_hit,
                    model, prompt_version, used_rag, used_tools, fallback_used, is_demo
                )
                VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    resolved_run_id,
                    alert.id,
                    alert.source_dataset,
                    created,
                    report.verdict,
                    report.severity,
                    float(report.confidence),
                    tech_id,
                    tech_name,
                    report.reasoning,
                    json.dumps(report.evidence, ensure_ascii=False),
                    json.dumps(report.recommended_actions, ensure_ascii=False),
                    1 if report.needs_human else 0,
                    json.dumps(agent_run.retrieved_technique_ids, ensure_ascii=False),
                    json.dumps(agent_run.tool_calls, ensure_ascii=False),
                    json.dumps(returned_data_tools, ensure_ascii=False),
                    json.dumps(agent_run.tool_failures, ensure_ascii=False),
                    len(agent_run.tool_calls),
                    len(agent_run.tool_failures),
                    float(agent_run.latency_ms),
                    int(agent_run.retries),
                    len(agent_run.validation_errors),
                    json.dumps(agent_run.validation_errors, ensure_ascii=False),
                    len(agent_run.hallucinated_technique_ids),
                    json.dumps(agent_run.hallucinated_technique_ids, ensure_ascii=False),
                    agent_run.input_tokens,
                    agent_run.output_tokens,
                    agent_run.total_tokens,
                    resolved_cost,
                    1 if agent_run.cache_hit else 0,
                    agent_run.model,
                    agent_run.prompt_version,
                    1 if agent_run.used_rag else 0,
                    1 if agent_run.used_tools else 0,
                    1 if agent_run.fallback_used else 0,
                    1 if is_demo else 0,
                ),
            )
            conn.commit()

        return TriageRunRecord(
            run_id=resolved_run_id,
            alert_id=alert.id,
            source_dataset=alert.source_dataset,
            created_at=created,
            verdict=report.verdict,
            severity=report.severity,
            confidence=report.confidence,
            mitre_technique_id=tech_id,
            mitre_technique_name=tech_name,
            reasoning=report.reasoning,
            evidence=list(report.evidence),
            recommended_actions=list(report.recommended_actions),
            needs_human=report.needs_human,
            retrieved_technique_ids=list(agent_run.retrieved_technique_ids),
            tool_calls=list(agent_run.tool_calls),
            tools_returned_data=returned_data_tools,
            tool_failures=list(agent_run.tool_failures),
            latency_ms=agent_run.latency_ms,
            retries=agent_run.retries,
            validation_errors=list(agent_run.validation_errors),
            hallucinated_technique_ids=list(agent_run.hallucinated_technique_ids),
            input_tokens=agent_run.input_tokens,
            output_tokens=agent_run.output_tokens,
            total_tokens=agent_run.total_tokens,
            cost_usd=resolved_cost,
            cache_hit=agent_run.cache_hit,
            model=agent_run.model,
            prompt_version=agent_run.prompt_version,
            used_rag=agent_run.used_rag,
            used_tools=agent_run.used_tools,
            fallback_used=agent_run.fallback_used,
            is_demo=is_demo,
        )

    def save_feedback(
        self,
        payload: FeedbackCreate,
        *,
        is_demo: bool | None = None,
        created_at: str | None = None,
    ) -> FeedbackRecord | None:
        """Persist analyst feedback for an existing alert. Returns ``None`` if alert not found."""
        created = created_at or _utc_now_iso()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT is_demo FROM alerts WHERE id = ?",
                (payload.alert_id,),
            ).fetchone()
            if row is None:
                return None
            resolved_demo = int(row["is_demo"]) if is_demo is None else (1 if is_demo else 0)
            cur = conn.execute(
                """
                INSERT INTO feedback (alert_id, decision, comment, created_at, is_demo)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    payload.alert_id,
                    payload.decision,
                    payload.comment.strip(),
                    created,
                    resolved_demo,
                ),
            )
            conn.commit()
            fb_id = int(cur.lastrowid)
        return FeedbackRecord(
            id=fb_id,
            alert_id=payload.alert_id,
            decision=payload.decision,
            comment=payload.comment.strip(),
            created_at=created,
            is_demo=bool(resolved_demo),
        )

    @staticmethod
    def _row_to_run_record(row: sqlite3.Row) -> TriageRunRecord:
        return TriageRunRecord(
            run_id=str(row["run_id"]),
            alert_id=str(row["alert_id"]),
            source_dataset=row["source_dataset"],
            created_at=str(row["created_at"]),
            verdict=row["verdict"],
            severity=row["severity"],
            confidence=float(row["confidence"]),
            mitre_technique_id=row["mitre_technique_id"],
            mitre_technique_name=row["mitre_technique_name"],
            reasoning=str(row["reasoning"]),
            evidence=json.loads(row["evidence_json"] or "[]"),
            recommended_actions=json.loads(row["recommended_actions_json"] or "[]"),
            needs_human=bool(row["needs_human"]),
            retrieved_technique_ids=json.loads(row["retrieved_technique_ids_json"] or "[]"),
            tool_calls=json.loads(row["tool_calls_json"] or "[]"),
            tools_returned_data=json.loads(row["tools_returned_data_json"] or "[]"),
            tool_failures=json.loads(row["tool_failures_json"] or "[]"),
            latency_ms=float(row["latency_ms"]),
            retries=int(row["retries"]),
            validation_errors=json.loads(row["validation_errors_json"] or "[]"),
            hallucinated_technique_ids=json.loads(row["hallucinated_technique_ids_json"] or "[]"),
            input_tokens=row["input_tokens"],
            output_tokens=row["output_tokens"],
            total_tokens=row["total_tokens"],
            cost_usd=float(row["cost_usd"]),
            cache_hit=bool(row["cache_hit"]),
            model=str(row["model"]),
            prompt_version=str(row["prompt_version"]),
            used_rag=bool(row["used_rag"]),
            used_tools=bool(row["used_tools"]),
            fallback_used=bool(row["fallback_used"]),
            is_demo=bool(row["is_demo"]),
        )

    @staticmethod
    def _run_record_to_report(run: TriageRunRecord) -> TriageReport:
        tech = (
            MitreTechnique(
                id=run.mitre_technique_id,
                name=run.mitre_technique_name or run.mitre_technique_id,
            )
            if run.mitre_technique_id
            else None
        )
        return TriageReport(
            alert_id=run.alert_id,
            verdict=run.verdict,
            severity=run.severity,
            confidence=run.confidence,
            mitre_technique=tech,
            reasoning=run.reasoning,
            evidence=run.evidence,
            recommended_actions=run.recommended_actions,
            needs_human=run.needs_human,
        )

    def get_alert_detail(self, alert_id: str) -> AlertDetailResponse | None:
        """Fetch an alert with its triage run history and analyst feedback."""
        with self._connect() as conn:
            alert_row = conn.execute(
                "SELECT * FROM alerts WHERE id = ?",
                (alert_id,),
            ).fetchone()
            if alert_row is None:
                return None

            run_rows = conn.execute(
                "SELECT * FROM triage_runs WHERE alert_id = ? ORDER BY id DESC",
                (alert_id,),
            ).fetchall()
            fb_rows = conn.execute(
                "SELECT * FROM feedback WHERE alert_id = ? ORDER BY id DESC",
                (alert_id,),
            ).fetchall()

        alert = Alert(
            id=str(alert_row["id"]),
            timestamp=datetime.fromisoformat(str(alert_row["timestamp"])),
            source=alert_row["source"],
            source_dataset=alert_row["source_dataset"],
            host=str(alert_row["host"]),
            src_ip=str(alert_row["src_ip"]),
            dst_ip=alert_row["dst_ip"],
            user=alert_row["user"],
            event_type=str(alert_row["event_type"]),
            raw=str(alert_row["raw"] or ""),
            features=json.loads(alert_row["features_json"] or "{}"),
        )
        runs = [self._row_to_run_record(row) for row in run_rows]
        latest_run = runs[0] if runs else None
        latest_report = self._run_record_to_report(latest_run) if latest_run else None
        feedback = [
            FeedbackRecord(
                id=int(fb["id"]),
                alert_id=str(fb["alert_id"]),
                decision=fb["decision"],
                comment=str(fb["comment"] or ""),
                created_at=str(fb["created_at"]),
                is_demo=bool(fb["is_demo"]),
            )
            for fb in fb_rows
        ]
        is_demo = bool(alert_row["is_demo"]) or any(r.is_demo for r in runs)
        return AlertDetailResponse(
            alert=alert,
            latest_report=latest_report,
            latest_run=latest_run,
            runs=runs,
            feedback=feedback,
            is_demo=is_demo,
        )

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
        """Filter, sort, and paginate alerts joined with latest triage & feedback."""
        where_clauses: list[str] = []
        params: list[Any] = []

        if severity:
            where_clauses.append("r.severity = ?")
            params.append(severity.strip().lower())
        if verdict:
            where_clauses.append("r.verdict = ?")
            params.append(verdict.strip().lower())
        if source:
            where_clauses.append("a.source = ?")
            params.append(source.strip().lower())
        if dataset:
            where_clauses.append("a.source_dataset = ?")
            params.append(dataset.strip().lower())
        if start:
            where_clauses.append("substr(a.timestamp, 1, 10) >= ?")
            params.append(start[:10])
        if end:
            where_clauses.append("substr(a.timestamp, 1, 10) <= ?")
            params.append(end[:10])
        if needs_human is not None:
            where_clauses.append("COALESCE(r.needs_human, 0) = ?")
            params.append(1 if needs_human else 0)
        if q and q.strip():
            like_val = f"%{_escape_like(q.strip())}%"
            where_clauses.append(
                "("
                "a.id LIKE ? ESCAPE '\\' OR "
                "a.src_ip LIKE ? ESCAPE '\\' OR "
                "COALESCE(a.dst_ip, '') LIKE ? ESCAPE '\\' OR "
                "a.host LIKE ? ESCAPE '\\' OR "
                "COALESCE(a.user, '') LIKE ? ESCAPE '\\' OR "
                "a.event_type LIKE ? ESCAPE '\\' OR "
                "COALESCE(r.reasoning, '') LIKE ? ESCAPE '\\' OR "
                "COALESCE(r.mitre_technique_id, '') LIKE ? ESCAPE '\\'"
                ")"
            )
            params.extend([like_val] * 8)

        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        sort_expr = _ALERT_SORT_SQL.get(sort_by, _ALERT_SORT_SQL["timestamp"])
        direction = "ASC" if sort_order.strip().lower() == "asc" else "DESC"

        ctes = """
            WITH latest_runs AS (
                SELECT *, ROW_NUMBER() OVER (PARTITION BY alert_id ORDER BY id DESC) AS rn
                FROM triage_runs
            ),
            latest_fb AS (
                SELECT alert_id, decision,
                       ROW_NUMBER() OVER (PARTITION BY alert_id ORDER BY id DESC) AS rn
                FROM feedback
            )
        """
        from_join = """
            FROM alerts a
            LEFT JOIN latest_runs r ON r.alert_id = a.id AND r.rn = 1
            LEFT JOIN latest_fb f ON f.alert_id = a.id AND f.rn = 1
        """

        with self._connect() as conn:
            count_row = conn.execute(
                f"{ctes} SELECT COUNT(*) AS total, COALESCE(MAX(a.is_demo), 0) AS any_demo {from_join} {where_sql}",
                params,
            ).fetchone()
            total = int(count_row["total"]) if count_row else 0
            any_demo = bool(count_row["any_demo"]) if count_row else False

            rows = conn.execute(
                f"""
                {ctes}
                SELECT
                    a.id, a.timestamp, a.source, a.source_dataset, a.host,
                    a.src_ip, a.dst_ip, a.user, a.event_type, a.is_demo AS alert_is_demo,
                    r.verdict, r.severity, r.confidence, r.mitre_technique_id,
                    r.mitre_technique_name, COALESCE(r.needs_human, 0) AS needs_human,
                    r.reasoning, r.created_at AS triaged_at, r.is_demo AS run_is_demo,
                    f.decision AS feedback_status
                {from_join}
                {where_sql}
                ORDER BY {sort_expr} {direction}, a.id ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()

        items = [
            AlertListItem(
                id=str(row["id"]),
                timestamp=str(row["timestamp"]),
                source=row["source"],
                source_dataset=row["source_dataset"],
                host=str(row["host"]),
                src_ip=str(row["src_ip"]),
                dst_ip=row["dst_ip"],
                user=row["user"],
                event_type=str(row["event_type"]),
                verdict=row["verdict"],
                severity=row["severity"],
                confidence=float(row["confidence"]) if row["confidence"] is not None else None,
                mitre_technique_id=row["mitre_technique_id"],
                mitre_technique_name=row["mitre_technique_name"],
                needs_human=bool(row["needs_human"]),
                reasoning=row["reasoning"],
                feedback_status=row["feedback_status"],
                triaged_at=row["triaged_at"],
                is_demo=bool(row["alert_is_demo"] or row["run_is_demo"]),
            )
            for row in rows
        ]
        return AlertListResponse(
            total=total,
            limit=limit,
            offset=offset,
            is_demo=any_demo or any(item.is_demo for item in items),
            items=items,
        )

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
        """List historical triage runs with filters, feedback status, and pagination."""
        where_clauses: list[str] = []
        params: list[Any] = []

        if severity:
            where_clauses.append("r.severity = ?")
            params.append(severity.strip().lower())
        if verdict:
            where_clauses.append("r.verdict = ?")
            params.append(verdict.strip().lower())
        if source:
            where_clauses.append("a.source = ?")
            params.append(source.strip().lower())
        if dataset:
            where_clauses.append("r.source_dataset = ?")
            params.append(dataset.strip().lower())
        if feedback_status:
            fb_norm = feedback_status.strip().lower()
            if fb_norm == "pending":
                where_clauses.append("f.decision IS NULL")
            elif fb_norm in ("accept", "reject"):
                where_clauses.append("f.decision = ?")
                params.append(fb_norm)
        if start:
            where_clauses.append("substr(a.timestamp, 1, 10) >= ?")
            params.append(start[:10])
        if end:
            where_clauses.append("substr(a.timestamp, 1, 10) <= ?")
            params.append(end[:10])
        if q and q.strip():
            like_val = f"%{_escape_like(q.strip())}%"
            where_clauses.append(
                "("
                "r.run_id LIKE ? ESCAPE '\\' OR "
                "a.id LIKE ? ESCAPE '\\' OR "
                "a.src_ip LIKE ? ESCAPE '\\' OR "
                "a.host LIKE ? ESCAPE '\\' OR "
                "COALESCE(a.user, '') LIKE ? ESCAPE '\\' OR "
                "COALESCE(r.mitre_technique_id, '') LIKE ? ESCAPE '\\' OR "
                "r.model LIKE ? ESCAPE '\\'"
                ")"
            )
            params.extend([like_val] * 7)

        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        ctes = """
            WITH latest_fb AS (
                SELECT alert_id, decision,
                       ROW_NUMBER() OVER (PARTITION BY alert_id ORDER BY id DESC) AS rn
                FROM feedback
            )
        """
        from_join = """
            FROM triage_runs r
            JOIN alerts a ON a.id = r.alert_id
            LEFT JOIN latest_fb f ON f.alert_id = r.alert_id AND f.rn = 1
        """

        with self._connect() as conn:
            count_row = conn.execute(
                f"{ctes} SELECT COUNT(*) AS total, COALESCE(MAX(r.is_demo), 0) AS any_demo {from_join} {where_sql}",
                params,
            ).fetchone()
            total = int(count_row["total"]) if count_row else 0
            any_demo = bool(count_row["any_demo"]) if count_row else False

            rows = conn.execute(
                f"""
                {ctes}
                SELECT
                    r.run_id, r.alert_id, a.timestamp, r.created_at,
                    a.source, r.source_dataset, a.host, a.src_ip, a.user, a.event_type,
                    r.verdict, r.severity, r.confidence, r.mitre_technique_id,
                    r.mitre_technique_name, r.needs_human, r.model, r.prompt_version,
                    r.latency_ms, r.total_tokens, r.cost_usd, r.retries, r.fallback_used,
                    r.is_demo, f.decision AS feedback_status
                {from_join}
                {where_sql}
                ORDER BY r.created_at DESC, r.id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()

        items = [
            HistoryItem(
                run_id=str(row["run_id"]),
                alert_id=str(row["alert_id"]),
                timestamp=str(row["timestamp"]),
                created_at=str(row["created_at"]),
                source=row["source"],
                source_dataset=row["source_dataset"],
                host=str(row["host"]),
                src_ip=str(row["src_ip"]),
                user=row["user"],
                event_type=str(row["event_type"]),
                verdict=row["verdict"],
                severity=row["severity"],
                confidence=float(row["confidence"]),
                mitre_technique_id=row["mitre_technique_id"],
                mitre_technique_name=row["mitre_technique_name"],
                needs_human=bool(row["needs_human"]),
                model=str(row["model"]),
                prompt_version=str(row["prompt_version"]),
                latency_ms=float(row["latency_ms"]),
                total_tokens=row["total_tokens"],
                cost_usd=float(row["cost_usd"]),
                retries=int(row["retries"]),
                fallback_used=bool(row["fallback_used"]),
                feedback_status=row["feedback_status"],
                is_demo=bool(row["is_demo"]),
            )
            for row in rows
        ]
        return HistoryResponse(
            total=total,
            limit=limit,
            offset=offset,
            is_demo=any_demo or any(item.is_demo for item in items),
            items=items,
        )

    def get_metrics_summary(
        self,
        *,
        start: str | None = None,
        end: str | None = None,
        source_dataset: str | None = None,
        source: str | None = None,
        severity: str | None = None,
    ) -> MetricsSummaryResponse:
        """Compute all dashboard operational & threat metrics purely in SQL."""
        alert_filters: list[str] = []
        alert_params: list[Any] = []
        run_filters: list[str] = []
        run_params: list[Any] = []

        if start:
            s_day = start[:10]
            alert_filters.append("substr(a.timestamp, 1, 10) >= ?")
            alert_params.append(s_day)
            run_filters.append("substr(a.timestamp, 1, 10) >= ?")
            run_params.append(s_day)
        if end:
            e_day = end[:10]
            alert_filters.append("substr(a.timestamp, 1, 10) <= ?")
            alert_params.append(e_day)
            run_filters.append("substr(a.timestamp, 1, 10) <= ?")
            run_params.append(e_day)
        if source_dataset:
            ds = source_dataset.strip().lower()
            alert_filters.append("a.source_dataset = ?")
            alert_params.append(ds)
            run_filters.append("a.source_dataset = ?")
            run_params.append(ds)
        if source:
            src = source.strip().lower()
            alert_filters.append("a.source = ?")
            alert_params.append(src)
            run_filters.append("a.source = ?")
            run_params.append(src)
        if severity:
            sev = severity.strip().lower()
            run_filters.append("r.severity = ?")
            run_params.append(sev)

        alert_where = f"WHERE {' AND '.join(alert_filters)}" if alert_filters else ""
        run_where = f"WHERE {' AND '.join(run_filters)}" if run_filters else ""

        latest_ctes = f"""
            WITH latest_runs AS (
                SELECT *, ROW_NUMBER() OVER (PARTITION BY alert_id ORDER BY id DESC) AS rn
                FROM triage_runs
            ),
            latest_fb AS (
                SELECT alert_id, decision,
                       ROW_NUMBER() OVER (PARTITION BY alert_id ORDER BY id DESC) AS rn
                FROM feedback
            ),
            filtered_latest AS (
                SELECT
                    a.id AS alert_id,
                    a.timestamp AS alert_timestamp,
                    a.source AS alert_source,
                    a.source_dataset AS alert_dataset,
                    a.src_ip,
                    a.user,
                    a.features_json,
                    a.is_demo AS alert_is_demo,
                    r.verdict,
                    r.severity,
                    r.confidence,
                    r.mitre_technique_id,
                    r.mitre_technique_name,
                    r.needs_human,
                    r.is_demo AS run_is_demo,
                    f.decision AS fb_decision
                FROM alerts a
                JOIN latest_runs r ON r.alert_id = a.id AND r.rn = 1
                LEFT JOIN latest_fb f ON f.alert_id = a.id AND f.rn = 1
                {run_where}
            ),
            filtered_runs AS (
                SELECT
                    r.*,
                    a.timestamp AS alert_timestamp,
                    a.source AS alert_source
                FROM triage_runs r
                JOIN alerts a ON a.id = r.alert_id
                {run_where}
            )
        """

        with self._connect() as conn:
            total_alerts_row = conn.execute(
                f"SELECT COUNT(*) AS cnt, COALESCE(SUM(a.is_demo), 0) AS demo_cnt FROM alerts a {alert_where}",
                alert_params,
            ).fetchone()
            total_alerts = int(total_alerts_row["cnt"]) if total_alerts_row else 0
            demo_alert_count = int(total_alerts_row["demo_cnt"]) if total_alerts_row else 0

            # Latest-per-alert KPIs
            kpi_row = conn.execute(
                f"""
                {latest_ctes}
                SELECT
                    COUNT(*) AS triaged_alerts,
                    COALESCE(SUM(CASE WHEN fb_decision IS NULL THEN 1 ELSE 0 END), 0) AS open_alerts,
                    COALESCE(SUM(needs_human), 0) AS needs_human_count,
                    COALESCE(AVG(confidence), 0.0) AS avg_confidence,
                    COALESCE(SUM(CASE WHEN verdict = 'false_positive' THEN 1 ELSE 0 END), 0) AS fp_count,
                    COALESCE(SUM(CASE WHEN run_is_demo = 1 OR alert_is_demo = 1 THEN 1 ELSE 0 END), 0) AS demo_cnt
                FROM filtered_latest
                """,
                run_params,
            ).fetchone()
            triaged_alerts = int(kpi_row["triaged_alerts"]) if kpi_row else 0
            open_alerts_count = int(kpi_row["open_alerts"]) if kpi_row else 0
            needs_human_count = int(kpi_row["needs_human_count"]) if kpi_row else 0
            avg_confidence = round(float(kpi_row["avg_confidence"] or 0.0), 6) if kpi_row else 0.0
            fp_count = int(kpi_row["fp_count"]) if kpi_row else 0
            demo_triaged_count = int(kpi_row["demo_cnt"]) if kpi_row else 0

            needs_human_rate = round(needs_human_count / triaged_alerts, 6) if triaged_alerts else 0.0
            false_positive_rate = round(fp_count / triaged_alerts, 6) if triaged_alerts else 0.0

            # Counts by severity, verdict, dataset, source
            sev_rows = conn.execute(
                f"{latest_ctes} SELECT severity, COUNT(*) AS cnt FROM filtered_latest GROUP BY severity",
                run_params,
            ).fetchall()
            counts_by_severity = {str(r["severity"]): int(r["cnt"]) for r in sev_rows}

            verd_rows = conn.execute(
                f"{latest_ctes} SELECT verdict, COUNT(*) AS cnt FROM filtered_latest GROUP BY verdict",
                run_params,
            ).fetchall()
            counts_by_verdict = {str(r["verdict"]): int(r["cnt"]) for r in verd_rows}

            ds_rows = conn.execute(
                f"{latest_ctes} SELECT alert_dataset, COUNT(*) AS cnt FROM filtered_latest GROUP BY alert_dataset",
                run_params,
            ).fetchall()
            counts_by_dataset = {str(r["alert_dataset"]): int(r["cnt"]) for r in ds_rows}

            src_rows = conn.execute(
                f"{latest_ctes} SELECT alert_source, COUNT(*) AS cnt FROM filtered_latest GROUP BY alert_source",
                run_params,
            ).fetchall()
            counts_by_source = {str(r["alert_source"]): int(r["cnt"]) for r in src_rows}

            # Top MITRE techniques
            tech_rows = conn.execute(
                f"""
                {latest_ctes}
                SELECT
                    mitre_technique_id,
                    COALESCE(mitre_technique_name, mitre_technique_id) AS technique_name,
                    COUNT(*) AS cnt
                FROM filtered_latest
                WHERE mitre_technique_id IS NOT NULL AND mitre_technique_id != ''
                GROUP BY mitre_technique_id, technique_name
                ORDER BY cnt DESC, mitre_technique_id ASC
                LIMIT 15
                """,
                run_params,
            ).fetchall()
            counts_by_technique = [
                TechniqueCount(
                    technique_id=str(r["mitre_technique_id"]),
                    technique_name=str(r["technique_name"]),
                    count=int(r["cnt"]),
                )
                for r in tech_rows
            ]

            # Alerts over time (daily by severity)
            aot_rows = conn.execute(
                f"""
                {latest_ctes}
                SELECT substr(alert_timestamp, 1, 10) AS day, severity, COUNT(*) AS cnt
                FROM filtered_latest
                GROUP BY day, severity
                ORDER BY day ASC, severity ASC
                """,
                run_params,
            ).fetchall()
            alerts_over_time = [
                SeverityTimePoint(
                    date=str(r["day"]),
                    severity=r["severity"],
                    count=int(r["cnt"]),
                )
                for r in aot_rows
            ]

            # Technique by day
            tbd_rows = conn.execute(
                f"""
                {latest_ctes}
                SELECT
                    substr(alert_timestamp, 1, 10) AS day,
                    mitre_technique_id,
                    COALESCE(mitre_technique_name, mitre_technique_id) AS technique_name,
                    COUNT(*) AS cnt
                FROM filtered_latest
                WHERE mitre_technique_id IS NOT NULL AND mitre_technique_id != ''
                GROUP BY day, mitre_technique_id, technique_name
                ORDER BY day ASC, cnt DESC
                """,
                run_params,
            ).fetchall()
            technique_by_day = [
                TechniqueDayPoint(
                    date=str(r["day"]),
                    technique_id=str(r["mitre_technique_id"]),
                    technique_name=str(r["technique_name"]),
                    count=int(r["cnt"]),
                )
                for r in tbd_rows
            ]

            # Top source IPs
            ip_rows = conn.execute(
                f"""
                {latest_ctes}
                SELECT
                    src_ip,
                    COUNT(*) AS cnt,
                    COALESCE(SUM(CASE WHEN verdict = 'true_positive' THEN 1 ELSE 0 END), 0) AS tp_cnt
                FROM filtered_latest
                GROUP BY src_ip
                ORDER BY cnt DESC, tp_cnt DESC, src_ip ASC
                LIMIT 10
                """,
                run_params,
            ).fetchall()
            top_source_ips = [
                SourceIPCount(
                    src_ip=str(r["src_ip"]),
                    count=int(r["cnt"]),
                    true_positive_count=int(r["tp_cnt"]),
                )
                for r in ip_rows
            ]

            # Top targeted usernames
            user_rows = conn.execute(
                f"""
                {latest_ctes}
                SELECT user, COUNT(*) AS cnt
                FROM filtered_latest
                WHERE user IS NOT NULL AND trim(user) != ''
                GROUP BY user
                ORDER BY cnt DESC, user ASC
                LIMIT 10
                """,
                run_params,
            ).fetchall()
            top_targeted_users = [
                NameCount(name=str(r["user"]), count=int(r["cnt"])) for r in user_rows
            ]

            # Top destination ports via SQLite json_each
            port_rows = conn.execute(
                f"""
                {latest_ctes}
                SELECT CAST(j.value AS TEXT) AS port_str, COUNT(*) AS cnt
                FROM filtered_latest,
                     json_each(filtered_latest.features_json, '$.top_dst_ports') AS j
                WHERE json_valid(filtered_latest.features_json)
                  AND json_type(filtered_latest.features_json, '$.top_dst_ports') = 'array'
                GROUP BY port_str
                ORDER BY cnt DESC, port_str ASC
                LIMIT 10
                """,
                run_params,
            ).fetchall()
            top_dst_ports = [
                NameCount(name=str(r["port_str"]), count=int(r["cnt"])) for r in port_rows
            ]

            # Confidence histogram (10 equal-width bins [0.0, 0.1) .. [0.9, 1.0])
            hist_rows = conn.execute(
                f"""
                {latest_ctes}
                SELECT
                    CASE
                        WHEN confidence >= 1.0 THEN 9
                        WHEN confidence < 0.0 THEN 0
                        ELSE CAST(confidence * 10 AS INT)
                    END AS bin_idx,
                    COUNT(*) AS cnt
                FROM filtered_latest
                GROUP BY bin_idx
                ORDER BY bin_idx ASC
                """,
                run_params,
            ).fetchall()
            hist_map = {int(r["bin_idx"]): int(r["cnt"]) for r in hist_rows}
            confidence_histogram = [
                ConfidenceBin(
                    bin_label=f"{i / 10:.1f}-{(i + 1) / 10:.1f}",
                    bin_start=round(i / 10, 1),
                    bin_end=round((i + 1) / 10, 1),
                    count=hist_map.get(i, 0),
                )
                for i in range(10)
            ]

            # Needs-human rate over time
            nh_rows = conn.execute(
                f"""
                {latest_ctes}
                SELECT
                    substr(alert_timestamp, 1, 10) AS day,
                    COUNT(*) AS total,
                    COALESCE(SUM(needs_human), 0) AS nh_cnt
                FROM filtered_latest
                GROUP BY day
                ORDER BY day ASC
                """,
                run_params,
            ).fetchall()
            needs_human_over_time = [
                NeedsHumanTimePoint(
                    date=str(r["day"]),
                    total=int(r["total"]),
                    needs_human_count=int(r["nh_cnt"]),
                    rate=round(int(r["nh_cnt"]) / int(r["total"]), 6) if int(r["total"]) else 0.0,
                )
                for r in nh_rows
            ]

            # Operational run metrics across filtered_runs (pure SQL)
            ops_row = conn.execute(
                f"""
                {latest_ctes}
                SELECT
                    COUNT(*) AS total_runs,
                    COALESCE(AVG(CASE WHEN validation_error_count > 0 THEN 1.0 ELSE 0.0 END), 0.0) AS validation_failure_rate,
                    COALESCE(AVG(CASE WHEN retries > 0 THEN 1.0 ELSE 0.0 END), 0.0) AS retry_rate,
                    COALESCE(AVG(CASE WHEN hallucinated_count > 0 THEN 1.0 ELSE 0.0 END), 0.0) AS hallucinated_id_rate,
                    COALESCE(AVG(CASE WHEN tool_failure_count > 0 THEN 1.0 ELSE 0.0 END), 0.0) AS tool_failure_rate,
                    COALESCE(SUM(tool_failure_count), 0) AS sum_tool_failures,
                    COALESCE(SUM(tool_call_count), 0) AS sum_tool_calls,
                    COALESCE(AVG(COALESCE(total_tokens, 0)), 0.0) AS avg_tokens,
                    COALESCE(SUM(COALESCE(total_tokens, 0)), 0) AS sum_tokens,
                    COALESCE(AVG(cost_usd), 0.0) AS avg_cost,
                    COALESCE(SUM(cost_usd), 0.0) AS sum_cost
                FROM filtered_runs
                """,
                run_params,
            ).fetchone()
            total_runs = int(ops_row["total_runs"]) if ops_row else 0
            sum_tool_calls = int(ops_row["sum_tool_calls"]) if ops_row else 0
            sum_tool_failures = int(ops_row["sum_tool_failures"]) if ops_row else 0

            # Latency p50 and p95 in pure SQL via window functions
            lat_row = conn.execute(
                f"""
                {latest_ctes},
                ordered_lat AS (
                    SELECT
                        latency_ms,
                        ROW_NUMBER() OVER (ORDER BY latency_ms ASC) AS rn,
                        COUNT(*) OVER () AS cnt
                    FROM filtered_runs
                )
                SELECT
                    COALESCE(MAX(CASE WHEN rn = ((cnt + 1) / 2) THEN latency_ms END), 0.0) AS p50_ms,
                    COALESCE(MAX(CASE WHEN rn = MIN(cnt, MAX(1, (cnt * 95 + 99) / 100)) THEN latency_ms END), 0.0) AS p95_ms
                FROM ordered_lat
                """,
                run_params,
            ).fetchone()

            # Analyst agreement rate by verdict in SQL
            fb_rows = conn.execute(
                f"""
                {latest_ctes}
                SELECT
                    verdict,
                    COUNT(*) AS total_fb,
                    COALESCE(SUM(CASE WHEN fb_decision = 'accept' THEN 1 ELSE 0 END), 0) AS accept_cnt,
                    COALESCE(SUM(CASE WHEN fb_decision = 'reject' THEN 1 ELSE 0 END), 0) AS reject_cnt
                FROM filtered_latest
                WHERE fb_decision IS NOT NULL
                GROUP BY verdict
                ORDER BY verdict ASC
                """,
                run_params,
            ).fetchall()
            agreement_by_verdict = [
                AgreementByVerdict(
                    verdict=r["verdict"],
                    total_feedback=int(r["total_fb"]),
                    accept_count=int(r["accept_cnt"]),
                    reject_count=int(r["reject_cnt"]),
                    agreement_rate=round(int(r["accept_cnt"]) / int(r["total_fb"]), 6)
                    if int(r["total_fb"])
                    else 0.0,
                )
                for r in fb_rows
            ]

        return MetricsSummaryResponse(
            total_alerts=total_alerts,
            triaged_alerts=triaged_alerts,
            total_runs=total_runs,
            open_alerts_count=open_alerts_count,
            needs_human_count=needs_human_count,
            needs_human_rate=needs_human_rate,
            average_confidence=avg_confidence,
            false_positive_rate=false_positive_rate,
            counts_by_severity=counts_by_severity,
            counts_by_verdict=counts_by_verdict,
            counts_by_dataset=counts_by_dataset,
            counts_by_source=counts_by_source,
            counts_by_technique=counts_by_technique,
            alerts_over_time=alerts_over_time,
            technique_by_day=technique_by_day,
            top_source_ips=top_source_ips,
            top_targeted_users=top_targeted_users,
            top_dst_ports=top_dst_ports,
            confidence_histogram=confidence_histogram,
            needs_human_over_time=needs_human_over_time,
            latency_p50_ms=round(float(lat_row["p50_ms"] or 0.0), 3) if lat_row else 0.0,
            latency_p95_ms=round(float(lat_row["p95_ms"] or 0.0), 3) if lat_row else 0.0,
            validation_failure_rate=round(float(ops_row["validation_failure_rate"] or 0.0), 6)
            if ops_row
            else 0.0,
            retry_rate=round(float(ops_row["retry_rate"] or 0.0), 6) if ops_row else 0.0,
            hallucinated_id_rate=round(float(ops_row["hallucinated_id_rate"] or 0.0), 6)
            if ops_row
            else 0.0,
            tool_failure_rate=round(float(ops_row["tool_failure_rate"] or 0.0), 6)
            if ops_row
            else 0.0,
            tool_call_failure_rate=round(sum_tool_failures / sum_tool_calls, 6)
            if sum_tool_calls
            else 0.0,
            avg_tokens_per_alert=round(float(ops_row["avg_tokens"] or 0.0), 2)
            if ops_row
            else 0.0,
            total_tokens=int(ops_row["sum_tokens"] or 0) if ops_row else 0,
            avg_cost_per_alert_usd=round(float(ops_row["avg_cost"] or 0.0), 8)
            if ops_row
            else 0.0,
            total_cost_usd=round(float(ops_row["sum_cost"] or 0.0), 8) if ops_row else 0.0,
            analyst_agreement_by_verdict=agreement_by_verdict,
            is_demo=(demo_alert_count > 0 or demo_triaged_count > 0),
            demo_row_count=max(demo_alert_count, demo_triaged_count),
        )
