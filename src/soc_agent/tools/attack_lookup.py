"""
soc_agent.tools.attack_lookup
=============================
Lookup MITRE ATT&CK technique name and short description from the local STIX KB.
"""
from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from soc_agent.config import get_settings
from soc_agent.kb.stix_loader import TechniqueChunk, load_techniques

# In-process cache keyed by (resolved_path_str, mtime_ns) to avoid re-parsing the
# 55 MB STIX bundle repeatedly while staying fresh if the file changes.
_KB_CACHE: dict[tuple[str, int], dict[str, TechniqueChunk]] = {}


class AttackLookupResult(BaseModel):
    """Typed output of ``lookup_attack_technique``."""

    status: Literal["ok", "not_found", "unavailable"]
    technique_id: str
    name: str | None = None
    short_description: str | None = None
    tactics: list[str] = Field(default_factory=list)
    url: str | None = None
    error: str | None = None


def _truncate_description(text: str, max_chars: int) -> str:
    cleaned = " ".join(text.split())
    if max_chars <= 0 or len(cleaned) <= max_chars:
        return cleaned
    cutoff = cleaned.rfind(" ", 0, max_chars)
    if cutoff < max_chars // 2:
        cutoff = max_chars
    return cleaned[:cutoff].rstrip(" ,;:") + "..."


def _load_technique_index(stix_path: Path) -> dict[str, TechniqueChunk]:
    resolved = stix_path.resolve()
    mtime_ns = resolved.stat().st_mtime_ns
    cache_key = (str(resolved), mtime_ns)
    cached = _KB_CACHE.get(cache_key)
    if cached is not None:
        return cached

    chunks = load_techniques(resolved)
    index = {chunk.id.upper(): chunk for chunk in chunks}
    _KB_CACHE[cache_key] = index
    return index


def lookup_attack_technique(
    technique_id: str,
    *,
    stix_path: Path | str | None = None,
    max_description_chars: int = 400,
) -> AttackLookupResult:
    """
    Resolve a MITRE ATT&CK ``technique_id`` (e.g. ``'T1110'``) to its name and
    short description from the local STIX knowledge base. Never raises on missing files.
    """
    norm_id = technique_id.strip().upper()
    if not norm_id:
        return AttackLookupResult(
            status="not_found",
            technique_id="",
            error="empty technique_id",
        )

    resolved_stix = Path(stix_path) if stix_path is not None else get_settings().kb_stix_path
    if not resolved_stix.exists():
        return AttackLookupResult(
            status="unavailable",
            technique_id=norm_id,
            error=f"STIX knowledge base not found: {resolved_stix}",
        )

    try:
        index = _load_technique_index(resolved_stix)
    except Exception as exc:
        return AttackLookupResult(
            status="unavailable",
            technique_id=norm_id,
            error=f"failed to load STIX knowledge base: {exc}",
        )

    chunk = index.get(norm_id)
    if chunk is None:
        return AttackLookupResult(
            status="not_found",
            technique_id=norm_id,
            error=f"technique {norm_id} not found in active ATT&CK KB",
        )

    return AttackLookupResult(
        status="ok",
        technique_id=chunk.id,
        name=chunk.name,
        short_description=_truncate_description(chunk.description, max_description_chars),
        tactics=list(chunk.tactics),
        url=chunk.url,
    )
