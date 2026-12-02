"""
soc_agent.kb.retriever
======================
Query the MITRE ATT&CK ChromaDB knowledge base for relevant techniques.

Security: ``build_query`` derives search text strictly from ``alert.source``,
``alert.event_type``, and safe numeric/boolean/protocol/port telemetry in
``alert.features``. Raw log lines, usernames, hostnames, and ground-truth labels
are never included in queries.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import chromadb
from pydantic import BaseModel, Field

from soc_agent.config import get_settings
from soc_agent.kb.indexer import SentenceTransformerEmbedder, TextEmbedder
from soc_agent.kb.stix_loader import (
    extract_active_attack_ids,
    load_attack_ids_cache,
)
from soc_agent.schemas import Alert

_SAFE_TOKEN_RE = re.compile(r"[^a-zA-Z0-9_\- ]+")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")

_PROTO_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}


class RetrievedTechnique(BaseModel):
    """A single MITRE ATT&CK technique returned by semantic retrieval."""

    id: str
    name: str
    description: str = ""
    detection: str = ""
    mitigations: list[str] = Field(default_factory=list)
    tactics: list[str] = Field(default_factory=list)
    is_subtechnique: bool = False
    url: str | None = None
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    document: str = ""


def _sanitize_label(value: str, max_len: int = 64) -> str:
    """Normalize an event_type or source identifier into plain alphanumeric words."""
    cleaned = _CTRL_RE.sub(" ", value)
    cleaned = _SAFE_TOKEN_RE.sub(" ", cleaned).replace("_", " ").replace("-", " ")
    return " ".join(cleaned.split())[:max_len]


def _int_feature(features: dict[str, Any], key: str, default: int = 0) -> int:
    val = features.get(key, default)
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, (int, float)):
        return int(val)
    return default


def _float_feature(features: dict[str, Any], key: str, default: float = 0.0) -> float:
    val = features.get(key, default)
    if isinstance(val, bool):
        return float(int(val))
    if isinstance(val, (int, float)):
        return float(val)
    return default


def _bool_feature(features: dict[str, Any], key: str) -> bool:
    return bool(features.get(key, False))


def _int_list_feature(features: dict[str, Any], key: str, limit: int = 5) -> list[int]:
    raw_val = features.get(key)
    if not isinstance(raw_val, list):
        return []
    out: list[int] = []
    for item in raw_val[:limit]:
        if isinstance(item, int) and not isinstance(item, bool):
            out.append(item)
    return out


def build_query(alert: Alert) -> str:
    """
    Construct a sanitized retrieval query from ``alert.source``, ``alert.event_type``,
    and safe structured features. Never uses ``alert.raw``, ``alert.user``,
    ``alert.host``, or ``top_usernames``.
    """
    source_clean = _sanitize_label(alert.source, max_len=32)
    event_clean = _sanitize_label(alert.event_type, max_len=64)
    features = alert.features or {}

    failed_count = _int_feature(features, "failed_count")
    invalid_user_count = _int_feature(features, "invalid_user_count")
    unique_users = _int_feature(features, "unique_users")
    attempts_per_min = _float_feature(features, "attempts_per_minute")
    success_after_failure = _bool_feature(features, "success_after_failure")
    max_attempts_exceeded = _bool_feature(features, "max_attempts_exceeded")

    flow_count = _int_feature(features, "flow_count")
    distinct_dst_ports = _int_feature(features, "distinct_dst_ports")
    distinct_dst_ips = _int_feature(features, "distinct_dst_ips")
    flow_rate = _float_feature(features, "flow_rate_per_sec")
    top_dst_ports = _int_list_feature(features, "top_dst_ports")
    top_protocols = _int_list_feature(features, "top_protocols")

    event_lower = event_clean.lower()
    parts: list[str] = []

    # Auth-log / SSH brute-force cues
    if alert.source == "auth_log" or "ssh" in event_lower or "login" in event_lower:
        if failed_count > 0 or invalid_user_count > 0 or "failed" in event_lower:
            parts.append(
                f"SSH brute force password guessing and credential access: "
                f"{failed_count} failed authentication attempts across {max(1, unique_users)} accounts "
                f"at {attempts_per_min:.1f} attempts per minute"
            )
        if invalid_user_count > 0:
            parts.append(f"{invalid_user_count} invalid user login failures")
        if success_after_failure:
            parts.append("successful authentication following repeated login failures using valid accounts")
        if max_attempts_exceeded:
            parts.append("maximum authentication attempts exceeded on sshd")

    # Network flow / port-scan cues
    is_port_scan = (
        "scan" in event_lower
        or distinct_dst_ports >= 5
        or (distinct_dst_ips >= 5 and flow_count >= 10)
    )
    if is_port_scan:
        proto_str = " ".join(_PROTO_NAMES.get(p, str(p)) for p in top_protocols)
        parts.append(
            f"Network service discovery and port scan enumeration: rapid {proto_str or 'network'} "
            f"connections probing {distinct_dst_ports} distinct destination ports and services "
            f"across {max(1, distinct_dst_ips)} remote hosts ({flow_count} flows at {flow_rate:.1f} flows per second)"
        )
    elif alert.source in ("netflow", "suricata", "zeek") and 22 in top_dst_ports and flow_count >= 5:
        parts.append(
            f"Brute force credential access and password guessing against SSH port 22: "
            f"{flow_count} repeated login connection attempts at {flow_rate:.1f} flows per second"
        )
    elif flow_count > 0 or distinct_dst_ports > 0 or distinct_dst_ips > 0:
        port_str = ", ".join(str(p) for p in top_dst_ports)
        summary = (
            f"Network traffic window ({event_clean}): {flow_count} flows to "
            f"{distinct_dst_ips} destination hosts across {distinct_dst_ports} service ports"
        )
        if port_str:
            summary += f" (top services {port_str})"
        parts.append(summary)

    if not parts:
        parts.append(f"Security alert from {source_clean} with event {event_clean}")

    query = ". ".join(parts)
    query = _CTRL_RE.sub(" ", " ".join(query.split())).strip()
    return query[:512]


def attack_ids(
    stix_path: Path | str | None = None,
    cache_path: Path | str | None = None,
) -> set[str]:
    """
    Return the set of all active MITRE ATT&CK technique and sub-technique IDs.

    Loads from the lightweight JSON ID cache if present, otherwise parses the
    STIX JSON file directly. Never loads the embedding model or ChromaDB.
    """
    settings = get_settings()
    resolved_cache = Path(cache_path) if cache_path is not None else settings.kb_ids_cache_path
    resolved_stix = Path(stix_path) if stix_path is not None else settings.kb_stix_path

    if cache_path is not None and resolved_cache.exists():
        return load_attack_ids_cache(resolved_cache)
    if stix_path is not None:
        return extract_active_attack_ids(resolved_stix)

    if resolved_cache.exists():
        return load_attack_ids_cache(resolved_cache)
    if resolved_stix.exists():
        return extract_active_attack_ids(resolved_stix)

    raise FileNotFoundError(
        f"Neither ATT&CK ID cache ({resolved_cache}) nor STIX file ({resolved_stix}) exists. "
        "Run scripts/build_kb.py first."
    )


class AttackRetriever:
    """ChromaDB-backed semantic retriever for MITRE ATT&CK techniques."""

    def __init__(
        self,
        *,
        persist_dir: Path | str | None = None,
        collection_name: str | None = None,
        model_name: str | None = None,
        stix_path: Path | str | None = None,
        ids_cache_path: Path | str | None = None,
        embedder: TextEmbedder | None = None,
    ) -> None:
        settings = get_settings()
        self.persist_dir = Path(persist_dir) if persist_dir is not None else settings.chroma_persist_dir
        self.collection_name = collection_name or settings.chroma_collection
        self.model_name = model_name or settings.embedding_model
        self.stix_path = Path(stix_path) if stix_path is not None else settings.kb_stix_path
        self.ids_cache_path = (
            Path(ids_cache_path) if ids_cache_path is not None else settings.kb_ids_cache_path
        )
        self._embedder = embedder

    @property
    def embedder(self) -> TextEmbedder:
        """Lazily construct the embedding model only when semantic retrieval is called."""
        if self._embedder is None:
            self._embedder = SentenceTransformerEmbedder(self.model_name)
        return self._embedder

    def attack_ids(self) -> set[str]:
        """Return valid active ATT&CK IDs without touching the embedding model."""
        return attack_ids(stix_path=self.stix_path, cache_path=self.ids_cache_path)

    def retrieve(self, alert: Alert, k: int = 3) -> list[RetrievedTechnique]:
        """Retrieve the top-``k`` relevant ATT&CK techniques for ``alert``."""
        if k < 1:
            raise ValueError("k must be at least 1")
        if not self.persist_dir.exists():
            raise FileNotFoundError(
                f"ChromaDB directory not found at {self.persist_dir}. Run scripts/build_kb.py first."
            )

        client = chromadb.PersistentClient(path=str(self.persist_dir))
        collection = client.get_collection(name=self.collection_name)
        total = collection.count()
        if total == 0:
            return []

        query_text = build_query(alert)
        query_vec = self.embedder.embed_query(query_text)

        result = collection.query(
            query_embeddings=[query_vec],
            n_results=min(k, total),
            include=["documents", "metadatas", "distances"],
        )

        ids_list = result.get("ids", [[]])[0]
        docs_list = result.get("documents", [[]])[0]
        metas_list = result.get("metadatas", [[]])[0]
        dists_list = result.get("distances", [[]])[0]

        items: list[RetrievedTechnique] = []
        for idx, tech_id in enumerate(ids_list):
            meta = metas_list[idx] if idx < len(metas_list) and metas_list[idx] else {}
            doc = docs_list[idx] if idx < len(docs_list) and docs_list[idx] else ""
            dist = float(dists_list[idx]) if idx < len(dists_list) else 1.0
            score = max(0.0, min(1.0, 1.0 - dist))

            mit_raw = meta.get("mitigations_json", "[]")
            try:
                mitigations = [str(m) for m in json.loads(str(mit_raw))]
            except Exception:
                mitigations = []

            tactics_raw = str(meta.get("tactics", "")).strip()
            tactics = [t for t in tactics_raw.split(",") if t] if tactics_raw else []
            url_val = str(meta.get("url", "")).strip() or None

            items.append(
                RetrievedTechnique(
                    id=str(meta.get("technique_id", tech_id)),
                    name=str(meta.get("name", tech_id)),
                    description=str(meta.get("description", "")),
                    detection=str(meta.get("detection", "")),
                    mitigations=mitigations,
                    tactics=tactics,
                    is_subtechnique=bool(meta.get("is_subtechnique", False)),
                    url=url_val,
                    score=round(score, 6),
                    document=doc,
                )
            )
        return items


def retrieve(alert: Alert, k: int = 3) -> list[RetrievedTechnique]:
    """Retrieve the top-``k`` relevant MITRE ATT&CK techniques for ``alert``."""
    return AttackRetriever().retrieve(alert, k=k)
