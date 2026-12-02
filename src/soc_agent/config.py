"""
soc_agent.config
================
Centralized configuration loaded from ``.env`` and environment variables.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import BaseModel, Field


def _optional_env(name: str) -> str | None:
    raw = os.getenv(name)
    if raw is None:
        return None
    stripped = raw.strip()
    return stripped or None


def _int_env(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _float_env(name: str, default: float, *, minimum: float = 0.0) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    if value <= minimum:
        return default
    return value


class Settings(BaseModel):
    """Runtime settings for the SOC Alert-Triage Agent."""

    llm_backend: Literal["gemini", "ollama"] = Field(default="gemini")
    gemini_api_key: str | None = Field(default=None)
    gemini_model: str = Field(default="gemini-2.5-flash")
    gemini_model_alt: str | None = Field(default=None)
    ollama_host: str = Field(default="http://localhost:11434")
    ollama_model: str | None = Field(default=None)
    llm_cache_dir: Path = Field(default=Path("./data/llm_cache"))
    llm_rpm: int = Field(default=15, ge=0)
    llm_max_retries: int = Field(default=3, ge=0)
    llm_timeout_s: float = Field(default=60.0, gt=0.0)

    abuseipdb_api_key: str | None = Field(default=None)
    ip_blocklist_path: Path = Field(default=Path("./data/blocklist.txt"))
    events_db_path: Path = Field(default=Path("./data/soc_events.sqlite3"))

    chroma_persist_dir: Path = Field(default=Path("./chroma_db"))
    chroma_collection: str = Field(default="mitre_attack")
    embedding_model: str = Field(default="all-MiniLM-L6-v2")
    kb_stix_path: Path = Field(default=Path("./data/kb/enterprise-attack.json"))
    kb_ids_cache_path: Path = Field(default=Path("./data/kb/attack_ids.json"))
    baselines_dir: Path = Field(default=Path("./models/baselines"))
    confidence_threshold: float = Field(default=0.60, ge=0.0, le=1.0)
    api_host: str = Field(default="0.0.0.0")
    api_port: int = Field(default=8000)
    api_base_url: str = Field(default="http://127.0.0.1:8000")
    api_max_body_bytes: int = Field(default=65536, ge=1024)
    demo_db_path: Path = Field(default=Path("./data/demo_soc.sqlite3"))
    log_level: str = Field(default="INFO")


def get_settings(env_file: Path | str | None = None) -> Settings:
    """
    Load environment variables (from ``.env`` if present) and return ``Settings``.

    Environment variables already set in the process take precedence over ``.env``.
    """
    load_dotenv(dotenv_path=env_file, override=False)
    api_port = _int_env("API_PORT", 8000, minimum=1)

    conf_raw = os.getenv("CONFIDENCE_THRESHOLD", "0.60").strip()
    try:
        confidence_threshold = float(conf_raw)
    except ValueError:
        confidence_threshold = 0.60
    confidence_threshold = min(1.0, max(0.0, confidence_threshold))

    backend_raw = os.getenv("LLM_BACKEND", "gemini").strip().lower()
    llm_backend: Literal["gemini", "ollama"] = (
        "ollama" if backend_raw == "ollama" else "gemini"
    )

    return Settings(
        llm_backend=llm_backend,
        gemini_api_key=_optional_env("GEMINI_API_KEY"),
        gemini_model=_optional_env("GEMINI_MODEL") or "gemini-2.5-flash",
        gemini_model_alt=_optional_env("GEMINI_MODEL_ALT"),
        ollama_host=(_optional_env("OLLAMA_HOST") or "http://localhost:11434").rstrip("/"),
        ollama_model=_optional_env("OLLAMA_MODEL"),
        llm_cache_dir=Path(_optional_env("LLM_CACHE_DIR") or "./data/llm_cache"),
        llm_rpm=_int_env("LLM_RPM", 15, minimum=0),
        llm_max_retries=_int_env("LLM_MAX_RETRIES", 3, minimum=0),
        llm_timeout_s=_float_env("LLM_TIMEOUT_S", 60.0, minimum=0.0),
        abuseipdb_api_key=_optional_env("ABUSEIPDB_API_KEY"),
        ip_blocklist_path=Path(_optional_env("IP_BLOCKLIST_PATH") or "./data/blocklist.txt"),
        events_db_path=Path(_optional_env("EVENTS_DB_PATH") or "./data/soc_events.sqlite3"),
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
        api_base_url=(_optional_env("API_BASE_URL") or "http://127.0.0.1:8000").rstrip("/"),
        api_max_body_bytes=_int_env("API_MAX_BODY_BYTES", 65536, minimum=1024),
        demo_db_path=Path(_optional_env("DEMO_DB_PATH") or "./data/demo_soc.sqlite3"),
        log_level=os.getenv("LOG_LEVEL", "INFO").strip() or "INFO",
    )
