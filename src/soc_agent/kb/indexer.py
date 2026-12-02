"""
soc_agent.kb.indexer
====================
Embed active MITRE ATT&CK technique chunks with ``sentence-transformers`` and
store them in a persistent ChromaDB vector index.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import chromadb

from soc_agent.config import get_settings
from soc_agent.kb.stix_loader import (
    TechniqueChunk,
    load_techniques,
    save_attack_ids_cache,
)


class TextEmbedder(Protocol):
    """Minimal embedding interface so tests can inject deterministic mock embedders."""

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        """Embed a batch of document texts into float vectors."""
        ...

    def embed_query(self, text: str) -> list[float]:
        """Embed a single query string into a float vector."""
        ...


_MODEL_CACHE: dict[str, object] = {}


class SentenceTransformerEmbedder:
    """Lazy-loading, cached wrapper around ``sentence_transformers.SentenceTransformer``."""

    def __init__(self, model_name: str, *, local_files_only: bool = False) -> None:
        self.model_name = model_name
        self.local_files_only = local_files_only

    def _get_model(self):  # type: ignore[no-untyped-def]
        if self.model_name not in _MODEL_CACHE:
            from sentence_transformers import SentenceTransformer

            try:
                _MODEL_CACHE[self.model_name] = SentenceTransformer(
                    self.model_name,
                    local_files_only=True,
                )
            except Exception:
                if self.local_files_only:
                    raise
                _MODEL_CACHE[self.model_name] = SentenceTransformer(
                    self.model_name,
                    local_files_only=False,
                )
        return _MODEL_CACHE[self.model_name]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        """Encode documents as L2-normalized dense embeddings."""
        if not texts:
            return []
        model = self._get_model()
        vectors = model.encode(
            texts,
            normalize_embeddings=True,
            show_progress_bar=False,
        )
        return [vec.tolist() for vec in vectors]

    def embed_query(self, text: str) -> list[float]:
        """Encode a single query as an L2-normalized dense embedding."""
        model = self._get_model()
        vector = model.encode(
            [text],
            normalize_embeddings=True,
            show_progress_bar=False,
        )[0]
        return vector.tolist()


@dataclass(frozen=True)
class IndexBuildSummary:
    """Summary returned after building the MITRE ATT&CK ChromaDB index."""

    technique_count: int
    persist_dir: str
    collection_name: str
    model_name: str
    ids_cache_path: str | None


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit].rstrip() + "..."


def _chunk_metadata(chunk: TechniqueChunk) -> dict[str, str | bool]:
    """Convert a ``TechniqueChunk`` into Chroma-compatible flat metadata."""
    return {
        "technique_id": chunk.id,
        "name": chunk.name,
        "description": _truncate(chunk.description, 2000),
        "detection": _truncate(chunk.detection, 1500),
        "mitigations_json": json.dumps(chunk.mitigations[:12]),
        "tactics": ",".join(chunk.tactics),
        "platforms": ",".join(chunk.platforms),
        "is_subtechnique": chunk.is_subtechnique,
        "url": chunk.url or "",
    }


def build_index(
    *,
    stix_path: Path | str | None = None,
    persist_dir: Path | str | None = None,
    collection_name: str | None = None,
    model_name: str | None = None,
    ids_cache_path: Path | str | None = None,
    embedder: TextEmbedder | None = None,
    reset: bool = True,
    batch_size: int = 64,
) -> IndexBuildSummary:
    """
    Parse MITRE ATT&CK STIX JSON, embed active technique chunks, and store in ChromaDB.

    Also writes a lightweight JSON cache of active technique IDs so ``attack_ids()``
    never requires loading the embedding model.
    """
    settings = get_settings()
    resolved_stix = Path(stix_path) if stix_path is not None else settings.kb_stix_path
    resolved_dir = Path(persist_dir) if persist_dir is not None else settings.chroma_persist_dir
    resolved_collection = collection_name or settings.chroma_collection
    resolved_model = model_name or settings.embedding_model
    resolved_cache = (
        Path(ids_cache_path) if ids_cache_path is not None else settings.kb_ids_cache_path
    )

    chunks = load_techniques(resolved_stix)
    if not chunks:
        raise ValueError(f"No active MITRE ATT&CK techniques found in {resolved_stix}")

    save_attack_ids_cache({chunk.id for chunk in chunks}, resolved_cache)

    resolved_dir.mkdir(parents=True, exist_ok=True)
    client = chromadb.PersistentClient(path=str(resolved_dir))

    if reset:
        try:
            client.delete_collection(name=resolved_collection)
        except Exception:
            pass

    collection = client.get_or_create_collection(
        name=resolved_collection,
        metadata={"hnsw:space": "cosine", "embedding_model": resolved_model},
    )

    active_embedder = embedder or SentenceTransformerEmbedder(resolved_model)

    for start in range(0, len(chunks), batch_size):
        batch = chunks[start : start + batch_size]
        docs = [chunk.to_document_text() for chunk in batch]
        embeddings = active_embedder.embed_documents(docs)
        collection.upsert(
            ids=[chunk.id for chunk in batch],
            documents=docs,
            embeddings=embeddings,
            metadatas=[_chunk_metadata(chunk) for chunk in batch],
        )

    return IndexBuildSummary(
        technique_count=len(chunks),
        persist_dir=str(resolved_dir),
        collection_name=resolved_collection,
        model_name=resolved_model,
        ids_cache_path=str(resolved_cache),
    )
