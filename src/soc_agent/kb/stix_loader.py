"""
soc_agent.kb.stix_loader
========================
Parse MITRE ATT&CK Enterprise STIX 2.x bundles into clean per-technique chunks.

Supports both:
- Modern ATT&CK STIX (v18+) where detection guidance lives in
  ``x-mitre-detection-strategy`` and ``x-mitre-analytic`` objects linked by
  ``detects`` relationships.
- Legacy ATT&CK STIX where detection guidance lives in ``x_mitre_detection``.

Only active techniques and sub-techniques (not revoked or deprecated) are kept.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

_CITATION_RE = re.compile(r"\(Citation:[^)]+\)")
_WHITESPACE_RE = re.compile(r"\s+")


class TechniqueChunk(BaseModel):
    """Normalized knowledge-base document for one active MITRE ATT&CK technique."""

    id: str = Field(..., description="MITRE ATT&CK external ID (e.g. 'T1110', 'T1110.001').")
    stix_id: str = Field(..., description="STIX object ID (e.g. 'attack-pattern--...').")
    name: str = Field(..., description="Technique name.")
    description: str = Field(default="", description="Clean technique description.")
    detection: str = Field(default="", description="Detection strategies and analytics summary.")
    mitigations: list[str] = Field(
        default_factory=list,
        description="Applicable active mitigations formatted with ID, name, and guidance.",
    )
    tactics: list[str] = Field(default_factory=list, description="ATT&CK kill-chain tactics.")
    platforms: list[str] = Field(default_factory=list, description="Target platforms.")
    is_subtechnique: bool = Field(default=False, description="True for Txxxx.xxx sub-techniques.")
    url: str | None = Field(default=None, description="MITRE ATT&CK reference URL.")

    def to_document_text(
        self,
        *,
        max_description_chars: int = 900,
        max_detection_chars: int = 700,
        max_mitigations_chars: int = 500,
    ) -> str:
        """
        Render a concise embedding-ready document combining ID, name, description,
        detection, and mitigations so key terms fit within small-transformer windows.
        """
        parts = [f"{self.id} - {self.name}"]
        if self.tactics:
            parts.append(f"Tactics: {', '.join(self.tactics)}")
        if self.description:
            parts.append(f"Description: {_truncate_text(self.description, max_description_chars)}")
        if self.detection:
            parts.append(f"Detection: {_truncate_text(self.detection, max_detection_chars)}")
        if self.mitigations:
            mit_joined = "; ".join(self.mitigations)
            parts.append(f"Mitigations: {_truncate_text(mit_joined, max_mitigations_chars)}")
        return "\n".join(parts)


def _clean_text(text: str | None) -> str:
    """Strip inline STIX citation markers and normalize whitespace."""
    if not text:
        return ""
    cleaned = _CITATION_RE.sub("", text)
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def _truncate_text(text: str, max_chars: int) -> str:
    """Truncate text cleanly at a word boundary when exceeding ``max_chars``."""
    if max_chars <= 0 or len(text) <= max_chars:
        return text
    cutoff = text.rfind(" ", 0, max_chars)
    if cutoff < max_chars // 2:
        cutoff = max_chars
    return text[:cutoff].rstrip(" ,;:") + "..."


def _is_active(obj: dict[str, Any]) -> bool:
    """Return True if the STIX object is neither revoked nor deprecated."""
    return not bool(obj.get("revoked", False)) and not bool(obj.get("x_mitre_deprecated", False))


def _extract_mitre_ref(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    """Extract ``(external_id, url)`` from a STIX object's ``mitre-attack`` reference."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            ext_id = ref.get("external_id")
            url = ref.get("url")
            return (str(ext_id).strip() if ext_id else None, str(url).strip() if url else None)
    return None, None


def _build_detection_text(
    attack_pattern: dict[str, Any],
    strategy_refs: list[str],
    objects_by_id: dict[str, dict[str, Any]],
) -> str:
    """Combine legacy ``x_mitre_detection`` and STIX v18+ detection strategies/analytics."""
    sections: list[str] = []
    legacy = _clean_text(attack_pattern.get("x_mitre_detection"))
    if legacy:
        sections.append(legacy)

    for strat_id in strategy_refs:
        strat = objects_by_id.get(strat_id)
        if not strat or not _is_active(strat):
            continue
        strat_name = _clean_text(strat.get("name"))
        strat_desc = _clean_text(strat.get("description"))
        analytic_descs: list[str] = []
        for analytic_id in strat.get("x_mitre_analytic_refs", []):
            analytic = objects_by_id.get(analytic_id)
            if not analytic or not _is_active(analytic):
                continue
            a_desc = _clean_text(analytic.get("description"))
            if a_desc and a_desc not in analytic_descs:
                analytic_descs.append(a_desc)

        pieces = [p for p in (strat_name, strat_desc) if p]
        if analytic_descs:
            pieces.append("Analytics: " + " | ".join(analytic_descs))
        if pieces:
            sections.append(" - ".join(pieces))

    return " ".join(sections).strip()


def load_techniques(stix_path: Path | str) -> list[TechniqueChunk]:
    """
    Load active MITRE ATT&CK techniques and sub-techniques from a STIX JSON file.

    Skips any revoked or deprecated ``attack-pattern`` objects and resolves
    active mitigations and detection strategies/analytics.
    """
    path = Path(stix_path)
    if not path.exists():
        raise FileNotFoundError(f"MITRE ATT&CK STIX file not found: {path}")

    with path.open("r", encoding="utf-8") as fh:
        bundle = json.load(fh)

    objects: list[dict[str, Any]] = bundle.get("objects", [])
    objects_by_id: dict[str, dict[str, Any]] = {
        obj["id"]: obj for obj in objects if isinstance(obj, dict) and "id" in obj
    }

    mitigates_by_target: dict[str, list[tuple[str, str]]] = defaultdict(list)
    detects_by_target: dict[str, list[str]] = defaultdict(list)

    for obj in objects:
        if obj.get("type") != "relationship" or not _is_active(obj):
            continue
        rel_type = obj.get("relationship_type")
        target_ref = obj.get("target_ref")
        source_ref = obj.get("source_ref")
        if not isinstance(target_ref, str) or not isinstance(source_ref, str):
            continue
        if rel_type == "mitigates":
            mitigates_by_target[target_ref].append((source_ref, _clean_text(obj.get("description"))))
        elif rel_type == "detects":
            detects_by_target[target_ref].append(source_ref)

    chunks: list[TechniqueChunk] = []
    for obj in objects:
        if obj.get("type") != "attack-pattern" or not _is_active(obj):
            continue
        ext_id, url = _extract_mitre_ref(obj)
        if not ext_id or not ext_id.startswith("T"):
            continue

        stix_id = str(obj["id"])
        tactics = sorted(
            {
                str(phase["phase_name"])
                for phase in obj.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack" and phase.get("phase_name")
            }
        )
        platforms = sorted({str(p) for p in obj.get("x_mitre_platforms", []) if p})

        mitigations: list[str] = []
        seen_mit_ids: set[str] = set()
        for coa_id, rel_desc in mitigates_by_target.get(stix_id, []):
            coa = objects_by_id.get(coa_id)
            if not coa or coa.get("type") != "course-of-action" or not _is_active(coa):
                continue
            mit_ext_id, _ = _extract_mitre_ref(coa)
            mit_name = _clean_text(coa.get("name"))
            if not mit_name:
                continue
            dedupe_key = mit_ext_id or mit_name
            if dedupe_key in seen_mit_ids:
                continue
            seen_mit_ids.add(dedupe_key)
            guidance = rel_desc or _clean_text(coa.get("description"))
            prefix = f"{mit_ext_id} {mit_name}".strip() if mit_ext_id else mit_name
            mitigations.append(f"{prefix}: {guidance}" if guidance else prefix)
        mitigations.sort()

        detection = _build_detection_text(
            obj,
            detects_by_target.get(stix_id, []),
            objects_by_id,
        )

        chunks.append(
            TechniqueChunk(
                id=ext_id,
                stix_id=stix_id,
                name=_clean_text(obj.get("name")) or ext_id,
                description=_clean_text(obj.get("description")),
                detection=detection,
                mitigations=mitigations,
                tactics=tactics,
                platforms=platforms,
                is_subtechnique=bool(obj.get("x_mitre_is_subtechnique", "." in ext_id)),
                url=url,
            )
        )

    chunks.sort(key=lambda c: c.id)
    return chunks


def extract_active_attack_ids(stix_path: Path | str) -> set[str]:
    """
    Extract the set of all active MITRE ATT&CK technique and sub-technique IDs
    directly from a STIX JSON file without loading any embedding model.
    """
    path = Path(stix_path)
    if not path.exists():
        raise FileNotFoundError(f"MITRE ATT&CK STIX file not found: {path}")

    with path.open("r", encoding="utf-8") as fh:
        bundle = json.load(fh)

    ids: set[str] = set()
    for obj in bundle.get("objects", []):
        if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
            continue
        if not _is_active(obj):
            continue
        ext_id, _ = _extract_mitre_ref(obj)
        if ext_id and ext_id.startswith("T"):
            ids.add(ext_id)
    return ids


def save_attack_ids_cache(ids: set[str], cache_path: Path | str) -> Path:
    """Persist sorted active ATT&CK IDs to a lightweight JSON file."""
    path = Path(cache_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(sorted(ids), fh, indent=2)
    return path


def load_attack_ids_cache(cache_path: Path | str) -> set[str]:
    """Load cached active ATT&CK IDs from JSON."""
    path = Path(cache_path)
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return {str(item) for item in data}
