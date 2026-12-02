"""
scripts.seed_demo_data
======================
Generate a deterministic demo SQLite database (``is_demo=True``) for the
Streamlit Demo Mode and offline UI walkthroughs.

Usage:
    python scripts/seed_demo_data.py --out data/demo_soc.sqlite3 --seed 42 --count 280
"""
from __future__ import annotations

import argparse
from pathlib import Path

from soc_agent.config import get_settings
from soc_agent.store.demo_seed import seed_demo_database


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python scripts/seed_demo_data.py",
        description="Seed a deterministic SQLite database with is_demo=True SOC triage rows.",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Output demo SQLite path (defaults to DEMO_DB_PATH from settings).",
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed.")
    parser.add_argument("--count", type=int, default=280, help="Number of demo alerts to generate.")
    parser.add_argument("--days", type=int, default=28, help="Span of days across demo alerts.")
    parser.add_argument(
        "--no-reset",
        action="store_true",
        help="Do not delete an existing demo DB before seeding.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    out_path = Path(args.out) if args.out else get_settings().demo_db_path
    counts = seed_demo_database(
        out_path,
        seed=args.seed,
        count=args.count,
        days=args.days,
        reset=not args.no_reset,
    )
    print(
        f"Seeded demo DB at {out_path}: "
        f"alerts={counts['alerts']} triage_runs={counts['triage_runs']} "
        f"feedback={counts['feedback']} (is_demo=True)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
