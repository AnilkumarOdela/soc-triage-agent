"""
soc_agent.ingestion.cli
=======================
Command-line interface to parse an SSH auth log file into JSONL ``Alert`` records.

Example:
    python -m soc_agent.ingestion.cli tests/fixtures/auth_sample.log \
        --year 2026 --dataset synthetic --out alerts.jsonl
"""
from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from soc_agent.ingestion.alert_builder import build_alerts
from soc_agent.ingestion.auth_log import parse_auth_lines
from soc_agent.schemas import SourceDataset


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for auth-log ingestion."""
    parser = argparse.ArgumentParser(
        prog="soc_agent.ingestion.cli",
        description="Ingest an OpenSSH auth log and write windowed Alert objects as JSONL.",
    )
    parser.add_argument(
        "logfile",
        type=Path,
        help="Path to the input auth log file.",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=datetime.now(timezone.utc).year,
        help=(
            "Start year for classic syslog timestamps; rolls forward on month wrap "
            "(defaults to current UTC year)."
        ),
    )
    parser.add_argument(
        "--dataset",
        required=True,
        choices=["loghub", "cicids2017", "synthetic"],
        help="Dataset origin tag attached to every emitted Alert.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output JSONL file path.",
    )
    parser.add_argument(
        "--window-seconds",
        type=int,
        default=300,
        help="Sliding window length in seconds (default: 300).",
    )
    parser.add_argument(
        "--min-failures",
        type=int,
        default=2,
        help="Minimum failure/invalid-user events to trigger an alert (default: 2).",
    )
    return parser


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Run the auth-log ingestion CLI and return a process exit code."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    logfile: Path = args.logfile
    if not logfile.is_file():
        print(f"Error: log file not found: {logfile}", file=sys.stderr)
        return 1

    line_count = 0

    def _iter_lines():
        nonlocal line_count
        with logfile.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line_count += 1
                yield line

    events = parse_auth_lines(_iter_lines(), default_year=args.year)
    dataset: SourceDataset = args.dataset
    alerts = build_alerts(
        events,
        source_dataset=dataset,
        window_seconds=args.window_seconds,
        min_failures=args.min_failures,
    )

    out_path: Path = args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for alert in alerts:
            fh.write(alert.model_dump_json() + "\n")

    print(
        f"Parsed {len(events)} events from {line_count} lines -> "
        f"wrote {len(alerts)} alerts to {out_path}"
    )
    return 0


def main() -> None:
    """Entry point when executed as ``python -m soc_agent.ingestion.cli``."""
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
