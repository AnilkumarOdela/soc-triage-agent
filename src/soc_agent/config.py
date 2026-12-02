"""
soc_agent.config
================
Centralized configuration loaded from ``.env`` and environment variables.
"""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, Field


class Settings(BaseModel):
    """Runtime settings for the SOC Alert-Triage Agent."""

    chroma_persist_dir: Path = Field(default=Path("./chroma_db"))
    chroma_collection: str = Field(default="mitre_attack")
    embedding_model: str = Field(default="all-MiniLM-L6-v2")
    kb_stix_path: Path = Field(default=Path("./data/kb/enterprise-attack.json"))
    kb_ids_cache_path: Path = Field(default=Path("./data/kb/attack_ids.json"))
    baselines_dir: Path = Field(default=Path("./models/baselines"))
    confidence_threshold: float = Field(default=0.60, ge=0.0, le=1.0)
    api_host: str = Field(default="0.0.0.0")
    api_port: int = Field(default=8000)
    log_level: str = Field(default="INFO")


def get_settings(env_file: Path | str | None = None) -> Settings:
    """
    Load environment variables (from ``.env`` if present) and return ``Settings``.

    Environment variables already set in the process take precedence over ``.env``.
    """
    load_dotenv(dotenv_path=env_file, override=False)
    port_raw = os.getenv("API_PORT", "8000").strip()
    try:
        api_port = int(port_raw)
    except ValueError:
        api_port = 8000

    conf_raw = os.getenv("CONFIDENCE_THRESHOLD", "0.60").strip()
    try:
        confidence_threshold = float(conf_raw)
    except ValueError:
        confidence_threshold = 0.60
    confidence_threshold = min(1.0, max(0.0, confidence_threshold))

    return Settings(
        chroma_persist_dir=Path(os.getenv("CHROMA_PERSIST_DIR", "./chroma_db")),
        chroma_collection=os.getenv("CHROMA_COLLECTION", "mitre_attack").strip() or "mitre_attack",
        embedding_model=os.getenv("EMBEDDING_MODEL", "all-MiniLM-L6-v2").strip()
        or "all-MiniLM-L6-v2",
        kb_stix_path=Path(os.getenv("KB_STIX_PATH", "./data/kb/enterprise-attack.json")),
        kb_ids_cache_path=Path(os.getenv("KB_IDS_CACHE_PATH", "./data/kb/attack_ids.json")),
        baselines_dir=Path(os.getenv("BASELINES_DIR", "./models/baselines")),
        confidence_threshold=confidence_threshold,
        api_host=os.getenv("API_HOST", "0.0.0.0").strip() or "0.0.0.0",
        api_port=api_port,
        log_level=os.getenv("LOG_LEVEL", "INFO").strip() or "INFO",
    )
