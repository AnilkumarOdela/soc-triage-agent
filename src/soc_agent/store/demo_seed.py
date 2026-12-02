"""
soc_agent.store.demo_seed
=========================
Seeded, deterministic demo database generator for Phase 6 UI Demo Mode.

Generates several hundred realistic triage rows spanning multiple weeks,
mixed severities, verdicts, MITRE techniques, datasets, tool outcomes,
latencies, tokens, and analyst feedback. Every row is tagged ``is_demo=True``.
Never reads ``test.jsonl`` and never presents demo rows as evaluation metrics.
"""
from __future__ import annotations

import hashlib
import random
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from soc_agent.agent.graph import AgentRun
from soc_agent.agent.prompts import PROMPT_VERSION
from soc_agent.schemas import (
    Alert,
    AlertSource,
    FeedbackCreate,
    MitreTechnique,
    Severity,
    SourceDataset,
    TriageReport,
    Verdict,
)
from soc_agent.store.db import SOCStore

# Fixed anchor timestamp so demo DB output is 100% deterministic across runs.
_ANCHOR_UTC = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)

_ATTACKER_IPS = (
    "198.51.100.10",
    "198.51.100.24",
    "198.51.100.77",
    "203.0.113.21",
    "203.0.113.42",
    "203.0.113.88",
    "192.0.2.45",
    "45.155.205.11",
    "185.220.101.34",
)
_INTERNAL_IPS = (
    "10.10.2.15",
    "10.20.1.12",
    "10.30.1.22",
    "192.168.10.8",
    "192.168.10.15",
    "172.16.0.1",
)
_HOSTS = ("bastion-01", "bastion-02", "db-01", "app-01", "edge-gw-01")
_ATTACK_USERS = ("root", "admin", "oracle", "postgres", "ubuntu", "test", "guest")
_CORP_USERS = ("alice", "bob", "charlie", "dana", "backup", "svc-deploy")
_MODELS = ("gemini-3.5-flash-lite", "gemini-2.5-flash", "ollama/qwen2.5:7b")

_SCENARIOS = (
    # (weight, dataset, source, event_type, verdict, severity, tech_id, tech_name)
    (24, "loghub", "auth_log", "ssh_failed_login_burst", "true_positive", "high", "T1110.001", "Password Guessing"),
    (12, "loghub", "auth_log", "ssh_failed_login_burst", "true_positive", "critical", "T1110", "Brute Force"),
    (10, "loghub", "auth_log", "ssh_failed_login_burst", "false_positive", "low", None, None),
    (6, "loghub", "auth_log", "ssh_failed_login_burst", "needs_review", "medium", "T1078", "Valid Accounts"),
    (16, "cicids2017", "netflow", "netflow_window", "true_positive", "high", "T1110", "Brute Force"),
    (14, "cicids2017", "netflow", "netflow_window", "true_positive", "medium", "T1046", "Network Service Discovery"),
    (22, "cicids2017", "netflow", "netflow_window", "false_positive", "low", None, None),
    (8, "cicids2017", "netflow", "netflow_window", "needs_review", "medium", "T1046", "Network Service Discovery"),
    (10, "synthetic", "auth_log", "ssh_failed_login_burst", "true_positive", "high", "T1110.004", "Credential Stuffing"),
    (10, "synthetic", "auth_log", "ssh_failed_login_burst", "false_positive", "low", None, None),
    (8, "synthetic", "netflow", "netflow_window", "true_positive", "critical", "T1046", "Network Service Discovery"),
    (6, "synthetic", "auth_log", "ssh_accepted_after_failures", "true_positive", "critical", "T1021.004", "SSH"),
    (6, "synthetic", "netflow", "netflow_window", "needs_review", "medium", "T1046", "Network Service Discovery"),
)


def _weighted_choice(rng: random.Random) -> tuple[SourceDataset, AlertSource, str, Verdict, Severity, str | None, str | None]:
    total_w = sum(item[0] for item in _SCENARIOS)
    pick = rng.uniform(0, total_w)
    upto = 0.0
    for weight, ds, src, ev, verd, sev, tid, tname in _SCENARIOS:
        upto += weight
        if pick <= upto:
            return ds, src, ev, verd, sev, tid, tname  # type: ignore[return-value]
    _, ds, src, ev, verd, sev, tid, tname = _SCENARIOS[0]
    return ds, src, ev, verd, sev, tid, tname  # type: ignore[return-value]


def seed_demo_database(
    db_path: Path | str,
    *,
    seed: int = 42,
    count: int = 280,
    days: int = 28,
    reset: bool = True,
) -> dict[str, int]:
    """
    Create or repopulate a seeded demo SQLite database at ``db_path``.

    Refuses to reset a database that already contains non-demo rows (``is_demo=0``)
    so real triage data can never be overwritten accidentally.
    """
    target = Path(db_path)
    if target.exists() and reset:
        with sqlite3.connect(str(target), timeout=5.0) as conn:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            if "alerts" in tables:
                real_count = conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE COALESCE(is_demo, 0) = 0"
                ).fetchone()[0]
                if real_count > 0:
                    raise RuntimeError(
                        f"Refusing to reset {target}: contains {real_count} non-demo alert rows."
                    )
        target.unlink()

    store = SOCStore(target)
    rng = random.Random(seed)
    start_utc = _ANCHOR_UTC - timedelta(days=max(1, days) - 1)

    feedback_count = 0
    for idx in range(count):
        ds, src, event_type, verdict, severity, tech_id, tech_name = _weighted_choice(rng)
        day_offset = rng.randint(0, max(1, days) - 1)
        sec_offset = rng.randint(0, 86399)
        alert_ts = start_utc + timedelta(days=day_offset, seconds=sec_offset)
        triaged_ts = alert_ts + timedelta(seconds=rng.randint(8, 120))

        is_attack = verdict == "true_positive"
        if src == "auth_log":
            src_ip = rng.choice(_ATTACKER_IPS if is_attack else _INTERNAL_IPS)
            dst_ip = None
            user = rng.choice(_ATTACK_USERS if is_attack else _CORP_USERS)
            host = rng.choice(_HOSTS[:3])
            failed_count = rng.randint(10, 48) if is_attack else rng.randint(2, 4)
            unique_users = rng.randint(2, 6) if is_attack else 1
            ports = [22]
            features = {
                "failed_count": failed_count,
                "unique_users": unique_users,
                "invalid_user_count": rng.randint(0, failed_count // 2) if is_attack else 0,
                "success_after_failure": verdict == "true_positive" and tech_id == "T1021.004",
                "attempts_per_minute": round(failed_count / 5.0, 2),
                "top_dst_ports": ports,
                "top_usernames": [user] + (["root", "admin"] if is_attack else []),
            }
            raw = (
                f"{alert_ts.strftime('%b %d %H:%M:%S')} {host} sshd[{10000 + idx}]: "
                f"Failed password for {user} from {src_ip} port {rng.randint(31000, 62000)} ssh2"
            )
        else:
            src_ip = "172.16.0.1" if (ds == "cicids2017" and is_attack) else rng.choice(
                _ATTACKER_IPS if is_attack else _INTERNAL_IPS
            )
            dst_ip = f"192.168.10.{rng.randint(5, 60)}"
            user = None
            host = dst_ip
            distinct_ports = (
                rng.randint(12, 120)
                if tech_id == "T1046"
                else (rng.randint(2, 4) if verdict == "needs_review" else 1)
            )
            flow_count = rng.randint(15, 220) if is_attack else rng.randint(3, 18)
            ports = (
                rng.sample([21, 22, 23, 25, 80, 110, 443, 445, 3389, 8080], k=min(4, distinct_ports))
                if distinct_ports > 1
                else [rng.choice([22, 80, 443])]
            )
            features = {
                "flow_count": flow_count,
                "distinct_dst_ports": distinct_ports,
                "distinct_dst_ips": rng.randint(1, 8),
                "flow_rate_per_sec": round(flow_count / 60.0, 3),
                "top_dst_ports": sorted(ports),
            }
            raw = (
                f"{alert_ts.isoformat()} {src_ip} -> {dst_ip}:{ports[0]} "
                f"proto=6 flows={flow_count} distinct_ports={distinct_ports}"
            )

        alert_id = hashlib.sha256(f"demo|{seed}|{idx}".encode("utf-8")).hexdigest()[:24]
        alert = Alert(
            id=alert_id,
            timestamp=alert_ts,
            source=src,
            source_dataset=ds,
            host=host,
            src_ip=src_ip,
            dst_ip=dst_ip,
            user=user,
            event_type=event_type,
            raw=raw,
            features=features,
        )

        # Calibrated confidence & needs_human
        if verdict == "needs_review":
            confidence = round(rng.uniform(0.38, 0.59), 2)
        elif verdict == "false_positive":
            confidence = round(rng.uniform(0.72, 0.96), 2)
        else:
            confidence = round(rng.uniform(0.74, 0.97), 2)
        needs_human = confidence < 0.60 or verdict == "needs_review"

        # Occasional retries, hallucinations, fallbacks, tool failures
        retried = rng.random() < 0.06
        fallback = retried and (rng.random() < 0.25)
        hallucinated = ["T9999"] if (retried and rng.random() < 0.35) else []
        val_errors = (
            [f"Hallucinated technique ID {hallucinated[0]}"]
            if hallucinated
            else (["Schema validation error at 'confidence'"] if retried else [])
        )
        if fallback:
            verdict = "needs_review"
            severity = "medium"
            confidence = 0.0
            tech_id = None
            tech_name = None
            needs_human = True

        tool_fail = rng.random() < 0.03
        ip_status = "unavailable" if tool_fail else ("ok" if src_ip in _ATTACKER_IPS[:6] else "no_signal")
        rel_count = rng.randint(1, 5) if (is_attack and rng.random() < 0.45) else 0
        tool_calls = [
            {
                "tool": "related_events",
                "status": "ok" if rel_count > 0 else "empty",
                "total_count": rel_count,
                "returned_data": rel_count > 0,
                "error": None,
            },
            {
                "tool": "ip_reputation",
                "status": ip_status,
                "source": "abuseipdb" if tool_fail else ("static_blocklist" if ip_status == "ok" else "none"),
                "is_malicious": True if ip_status == "ok" else None,
                "returned_data": ip_status == "ok",
                "error": "AbuseIPDB request timed out" if tool_fail else None,
            },
        ]
        if tech_id:
            tool_calls.append(
                {
                    "tool": "attack_lookup",
                    "technique_id": tech_id,
                    "status": "ok",
                    "returned_data": True,
                    "error": None,
                }
            )
        tool_failures = ["ip_reputation: AbuseIPDB request timed out"] if tool_fail else []
        tools_returned = [c["tool"] for c in tool_calls if c["returned_data"]]

        model = rng.choice(_MODELS)
        in_tok = rng.randint(1150, 1850) * (2 if retried else 1)
        out_tok = rng.randint(180, 360) * (2 if retried else 1)
        latency_ms = round(rng.uniform(950.0, 4200.0) + (3600.0 if retried else 0.0), 2)

        report = TriageReport(
            alert_id=alert_id,
            verdict=verdict,
            severity=severity,
            confidence=confidence,
            mitre_technique=(
                MitreTechnique(id=tech_id, name=tech_name or tech_id) if tech_id else None
            ),
            reasoning=(
                f"Demo triage summary ({ds}/{src}): observed {event_type} from {src_ip}"
                + (f" targeting user '{user}'." if user else f" across {features.get('distinct_dst_ports', 1)} destination ports.")
            ),
            evidence=[
                {"source": "alert", "detail": f"src_ip={src_ip}, event_type={event_type}"},
                {
                    "source": "ip_reputation" if ip_status == "ok" else "related_events",
                    "detail": (
                        "Matched demo blocklist indicator"
                        if ip_status == "ok"
                        else f"{rel_count} earlier events in 30m window"
                    ),
                },
            ],
            recommended_actions=(
                [
                    "Recommended only, not executed: inspect host authentication logs and verify source owner.",
                    "Recommended only, not executed: consider temporary perimeter rate-limiting if unauthorized.",
                ]
                if verdict != "false_positive"
                else ["Recommended only, not executed: no remediation needed; monitor baseline."]
            ),
            needs_human=needs_human,
        )

        agent_run = AgentRun(
            alert_id=alert_id,
            source_dataset=ds,
            report=report,
            retrieved_technique_ids=[tech_id] if tech_id else ["T1110", "T1046"],
            tool_calls=tool_calls,
            tools_returned_data=tools_returned,
            tool_failures=tool_failures,
            latency_ms=latency_ms,
            retries=1 if retried else 0,
            input_tokens=in_tok,
            output_tokens=out_tok,
            total_tokens=in_tok + out_tok,
            cache_hit=False,
            model=model,
            prompt_version=PROMPT_VERSION,
            validation_errors=val_errors,
            hallucinated_technique_ids=hallucinated,
            used_rag=True,
            used_tools=True,
            fallback_used=fallback,
        )

        store.save_triage(
            alert,
            agent_run,
            is_demo=True,
            created_at=triaged_ts.isoformat(),
            run_id=f"demo-run-{idx:04d}",
        )

        # Add analyst feedback on ~45% of alerts
        if rng.random() < 0.45:
            if verdict == "true_positive":
                decision = "accept" if rng.random() < 0.88 else "reject"
            elif verdict == "false_positive":
                decision = "accept" if rng.random() < 0.82 else "reject"
            else:
                decision = "accept" if rng.random() < 0.65 else "reject"

            comment = (
                "Confirmed with network/auth owner."
                if decision == "accept"
                else "Reclassified after checking scheduled maintenance/scanner allowlist."
            )
            store.save_feedback(
                FeedbackCreate(alert_id=alert_id, decision=decision, comment=comment),
                is_demo=True,
                created_at=(triaged_ts + timedelta(minutes=rng.randint(5, 180))).isoformat(),
            )
            feedback_count += 1

    return {"alerts": count, "triage_runs": count, "feedback": feedback_count}
