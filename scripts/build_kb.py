"""
scripts.build_kb
================
One-command builder for the MITRE ATT&CK ChromaDB knowledge base.

Usage:
    python scripts/build_kb.py
    python scripts/build_kb.py --download
"""
from __future__ import annotations

import argparse
from pathlib import Path

import requests

from soc_agent.config import get_settings
from soc_agent.kb.indexer import build_index

DEFAULT_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)


def download_stix_bundle(dest: Path, url: str = DEFAULT_STIX_URL, timeout: int = 120) -> Path:
    """Download the Enterprise ATT&CK STIX JSON bundle to ``dest``."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    response = requests.get(url, timeout=timeout)
    response.raise_for_status()
    dest.write_bytes(response.content)
    return dest


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(
        description="Build the MITRE ATT&CK ChromaDB knowledge base."
    )
    parser.add_argument(
        "--stix",
        type=Path,
        default=settings.kb_stix_path,
        help=f"Path to enterprise-attack.json (default: {settings.kb_stix_path})",
    )
    parser.add_argument(
        "--persist-dir",
        type=Path,
        default=settings.chroma_persist_dir,
        help=f"ChromaDB directory (default: {settings.chroma_persist_dir})",
    )
    parser.add_argument(
        "--collection",
        default=settings.chroma_collection,
        help=f"ChromaDB collection name (default: {settings.chroma_collection})",
    )
    parser.add_argument(
        "--model",
        default=settings.embedding_model,
        help=f"sentence-transformers model (default: {settings.embedding_model})",
    )
    parser.add_argument(
        "--ids-cache",
        type=Path,
        default=settings.kb_ids_cache_path,
        help=f"Output JSON cache for active ATT&CK IDs (default: {settings.kb_ids_cache_path})",
    )
    parser.add_argument(
        "--download",
        action="store_true",
        help="Download enterprise-attack.json from mitre-attack/attack-stix-data if missing (or overwrite).",
    )
    parser.add_argument(
        "--url",
        default=DEFAULT_STIX_URL,
        help="STIX JSON URL used with --download.",
    )
    args = parser.parse_args(argv)

    if args.download or not args.stix.exists():
        if not args.download and not args.stix.exists():
            print(f"STIX file not found at {args.stix}; downloading from {args.url} ...")
        else:
            print(f"Downloading Enterprise ATT&CK STIX bundle to {args.stix} ...")
        download_stix_bundle(args.stix, url=args.url)

    print(f"Building ChromaDB index with model={args.model} from {args.stix} ...")
    summary = build_index(
        stix_path=args.stix,
        persist_dir=args.persist_dir,
        collection_name=args.collection,
        model_name=args.model,
        ids_cache_path=args.ids_cache,
    )
    print(
        f"Indexed {summary.technique_count} active techniques into {summary.persist_dir} "
        f"(collection={summary.collection_name}); cached IDs at {summary.ids_cache_path}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
