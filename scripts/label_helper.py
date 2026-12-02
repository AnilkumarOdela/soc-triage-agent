"""
scripts.label_helper
====================
Interactive terminal CLI for gold-labelling LogHub alert windows and building
deterministic ~60/40 ``dev.jsonl`` / ``test.jsonl`` splits.

Progress is flushed and fsynced after every single labelled item so the analyst
can stop (``q`` or Ctrl+C) and resume later without losing work.

Usage:
    # Label unlabelled LogHub windows interactively
    python scripts/label_helper.py \
        --input data/labelled/loghub_unlabelled.jsonl \
        --output data/labelled/loghub_labelled.jsonl

    # Build stratified 60/40 dev/test splits from labelled JSONL sources
    python scripts/label_helper.py --build-splits
"""
from __future__ import annotations

import argparse
import os
import random
import re
from collections import defaultdict
from collections.abc import Callable, Sequence
from pathlib import Path

from soc_agent.schemas import Alert, AttackClass, LabelledAlert, Verdict

_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)

_VERDICT_ALIASES: dict[str, Verdict] = {
    "tp": "true_positive",
    "true_positive": "true_positive",
    "1": "true_positive",
    "fp": "false_positive",
    "false_positive": "false_positive",
    "2": "false_positive",
    "nr": "needs_review",
    "needs_review": "needs_review",
    "3": "needs_review",
}

_CLASS_ALIASES: dict[str, AttackClass] = {
    "1": "ssh_bruteforce",
    "ssh_bruteforce": "ssh_bruteforce",
    "2": "port_scan",
    "port_scan": "port_scan",
    "3": "benign",
    "benign": "benign",
    "4": "other",
    "other": "other",
}

_DEFAULT_TECHNIQUE_BY_CLASS: dict[AttackClass, str | None] = {
    "ssh_bruteforce": "T1110",
    "port_scan": "T1046",
    "benign": None,
    "other": None,
}


def load_alerts_jsonl(path: Path) -> list[Alert]:
    """Load ``Alert`` objects (or unwrap ``LabelledAlert`` lines) from a JSONL file."""
    if not path.is_file():
        raise FileNotFoundError(f"Input JSONL not found: {path}")

    alerts: list[Alert] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                alerts.append(Alert.model_validate_json(stripped))
            except Exception:
                # Also accept LabelledAlert JSONL by unwrapping .alert
                try:
                    labelled = LabelledAlert.model_validate_json(stripped)
                    alerts.append(labelled.alert)
                except Exception as exc:
                    raise ValueError(f"Invalid JSONL record at {path}:{line_no}: {exc}") from exc
    return alerts


def load_labelled_jsonl(path: Path) -> list[LabelledAlert]:
    """Load existing ``LabelledAlert`` records from JSONL; return empty list if missing."""
    if not path.is_file():
        return []
    records: list[LabelledAlert] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                records.append(LabelledAlert.model_validate_json(stripped))
            except Exception as exc:
                raise ValueError(f"Invalid LabelledAlert at {path}:{line_no}: {exc}") from exc
    return records


def _format_alert_for_terminal(alert: Alert, index: int, total: int) -> str:
    """Render an Alert window (features + raw log lines) cleanly for terminal review."""
    lines = [
        "=" * 78,
        f"[{index}/{total}] Alert ID: {alert.id} | dataset={alert.source_dataset} | source={alert.source}",
        f"Timestamp: {alert.timestamp.isoformat()} | src_ip={alert.src_ip} | host={alert.host} | user={alert.user}",
        f"Event type: {alert.event_type}",
        "Features:",
    ]
    for key in sorted(alert.features):
        lines.append(f"  - {key}: {alert.features[key]}")
    lines.append("--- RAW LOG LINES (UNTRUSTED DATA) ---")
    lines.append(alert.raw)
    lines.append("--- END RAW LOG LINES ---")
    return "\n".join(lines)


def _prompt_verdict(
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
) -> Verdict | str:
    """Prompt until a valid verdict, 'skip', or 'quit' is entered."""
    while True:
        raw = input_fn(
            "Verdict [tp=true_positive, fp=false_positive, nr=needs_review, s=skip, q=quit]: "
        ).strip().lower()
        if raw in ("s", "skip"):
            return "skip"
        if raw in ("q", "quit"):
            return "quit"
        if raw in _VERDICT_ALIASES:
            return _VERDICT_ALIASES[raw]
        output_fn("Invalid choice. Enter tp, fp, nr, s, or q.")


def _prompt_attack_class(
    verdict: Verdict,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
) -> AttackClass | None:
    """Prompt for attack class with sensible defaults based on chosen verdict."""
    default_cls: AttackClass = (
        "benign"
        if verdict == "false_positive"
        else ("ssh_bruteforce" if verdict == "true_positive" else "other")
    )
    while True:
        raw = input_fn(
            f"Attack class [1=ssh_bruteforce, 2=port_scan, 3=benign, 4=other] (default={default_cls}): "
        ).strip().lower()
        if not raw:
            return default_cls
        if raw in _CLASS_ALIASES:
            return _CLASS_ALIASES[raw]
        output_fn("Invalid class. Enter 1-4 or ssh_bruteforce/port_scan/benign/other.")


def _prompt_technique_id(
    attack_class: AttackClass | None,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
) -> str | None:
    """Prompt for a MITRE ATT&CK technique ID (e.g. T1110) or blank/none."""
    suggested = _DEFAULT_TECHNIQUE_BY_CLASS.get(attack_class) if attack_class else None
    hint = suggested if suggested is not None else "none"
    while True:
        raw = input_fn(
            f"MITRE technique ID (e.g. T1110, T1046, or 'none'; default={hint}): "
        ).strip()
        if not raw:
            return suggested
        if raw.lower() in ("none", "na", "n/a", "-"):
            return None
        if _TECHNIQUE_RE.match(raw):
            return raw.upper()
        output_fn("Invalid technique ID. Expected format T#### or T####.### (or 'none').")


def run_interactive_labelling(
    input_path: Path,
    output_path: Path,
    *,
    limit: int | None = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> dict[str, int]:
    """
    Run the interactive terminal labelling loop, saving after every item.

    Returns summary counts: ``{'total_input', 'already_labelled', 'newly_labelled', 'skipped'}``.
    """
    alerts = load_alerts_jsonl(input_path)
    existing = load_labelled_jsonl(output_path)
    done_ids = {rec.alert.id for rec in existing}

    pending = [alert for alert in alerts if alert.id not in done_ids]
    output_fn(
        f"Loaded {len(alerts)} alerts ({len(done_ids)} already labelled, {len(pending)} remaining)."
    )

    if not pending:
        return {
            "total_input": len(alerts),
            "already_labelled": len(done_ids),
            "newly_labelled": 0,
            "skipped": 0,
        }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    newly_labelled = 0
    skipped = 0

    with output_path.open("a", encoding="utf-8") as fh:
        for idx, alert in enumerate(pending, start=1):
            if limit is not None and newly_labelled >= limit:
                break

            output_fn(_format_alert_for_terminal(alert, len(done_ids) + idx, len(alerts)))
            try:
                verdict_choice = _prompt_verdict(input_fn, output_fn)
                if verdict_choice == "quit":
                    output_fn("Stopping cleanly. Progress has been saved.")
                    break
                if verdict_choice == "skip":
                    skipped += 1
                    continue

                verdict: Verdict = verdict_choice  # type: ignore[assignment]
                attack_class = _prompt_attack_class(verdict, input_fn, output_fn)
                technique_id = _prompt_technique_id(attack_class, input_fn, output_fn)
                notes_raw = input_fn("Optional note (Enter to skip): ").strip()
            except (EOFError, KeyboardInterrupt):
                output_fn("\nInterrupted. All prior labels were saved.")
                break

            record = LabelledAlert(
                alert=alert,
                source_dataset=alert.source_dataset,
                verdict=verdict,
                attack_class=attack_class,
                mitre_technique_id=technique_id,
                label_source="human",
                notes=notes_raw or None,
            )
            fh.write(record.model_dump_json() + "\n")
            fh.flush()
            os.fsync(fh.fileno())
            done_ids.add(alert.id)
            newly_labelled += 1
            output_fn(
                f"Saved [{newly_labelled}] {alert.id} -> verdict={verdict}, "
                f"class={attack_class}, mitre={technique_id}"
            )

    return {
        "total_input": len(alerts),
        "already_labelled": len(done_ids) - newly_labelled,
        "newly_labelled": newly_labelled,
        "skipped": skipped,
    }


def stratified_dev_test_split(
    records: Sequence[LabelledAlert],
    *,
    train_ratio: float = 0.6,
    seed: int = 42,
) -> tuple[list[LabelledAlert], list[LabelledAlert]]:
    """
    Split ``LabelledAlert`` records deterministically into dev (~60%) and test (~40%).

    Stratifies by ``(source_dataset, verdict, attack_class)`` and deduplicates by ``alert.id``.
    """
    if not 0.0 < train_ratio < 1.0:
        raise ValueError("train_ratio must be strictly between 0 and 1")

    unique_by_id: dict[str, LabelledAlert] = {}
    for rec in records:
        unique_by_id[rec.alert.id] = rec

    strata: dict[tuple[str, str, str | None], list[LabelledAlert]] = defaultdict(list)
    for rec in unique_by_id.values():
        key = (rec.source_dataset, rec.verdict, rec.attack_class)
        strata[key].append(rec)

    rng = random.Random(seed)
    dev: list[LabelledAlert] = []
    test: list[LabelledAlert] = []

    for key in sorted(strata, key=lambda k: (k[0], k[1], k[2] or "")):
        group = sorted(strata[key], key=lambda r: (r.alert.timestamp, r.alert.id))
        rng.shuffle(group)
        if len(group) == 1:
            dev.extend(group)
            continue
        split_idx = max(1, min(len(group) - 1, round(len(group) * train_ratio)))
        dev.extend(group[:split_idx])
        test.extend(group[split_idx:])

    dev.sort(key=lambda r: (r.source_dataset, r.alert.timestamp, r.alert.id))
    test.sort(key=lambda r: (r.source_dataset, r.alert.timestamp, r.alert.id))
    return dev, test


def build_splits_from_files(
    source_paths: Sequence[Path],
    *,
    dev_out: Path,
    test_out: Path,
    train_ratio: float = 0.6,
    seed: int = 42,
    force_rebuild_test: bool = False,
) -> tuple[int, int]:
    """Load labelled JSONL files, split ~60/40, and write ``dev.jsonl`` and ``test.jsonl``."""
    if test_out.exists() and test_out.stat().st_size > 0 and not force_rebuild_test:
        raise FileExistsError(
            f"{test_out} already exists and is LOCKED. Pass --force-rebuild-test only if "
            "you intentionally want to regenerate splits (e.g. after adding LogHub labels)."
        )

    all_records: list[LabelledAlert] = []
    for src in source_paths:
        if src.is_file():
            all_records.extend(load_labelled_jsonl(src))

    if not all_records:
        raise ValueError("No labelled records found in the provided source files.")

    dev, test = stratified_dev_test_split(all_records, train_ratio=train_ratio, seed=seed)

    dev_out.parent.mkdir(parents=True, exist_ok=True)
    with dev_out.open("w", encoding="utf-8") as fh:
        for rec in dev:
            fh.write(rec.model_dump_json() + "\n")

    test_out.parent.mkdir(parents=True, exist_ok=True)
    with test_out.open("w", encoding="utf-8") as fh:
        for rec in test:
            fh.write(rec.model_dump_json() + "\n")

    return len(dev), len(test)


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for ``label_helper.py``."""
    parser = argparse.ArgumentParser(
        prog="label_helper",
        description="Interactive terminal labeller for LogHub windows and dev/test splitter.",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("data/labelled/loghub_unlabelled.jsonl"),
        help="Input JSONL of unlabelled Alert windows.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/labelled/loghub_labelled.jsonl"),
        help="Output JSONL to append gold LabelledAlert records (supports resume).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional max number of new labels to record in this session.",
    )
    parser.add_argument(
        "--build-splits",
        action="store_true",
        help="Build stratified ~60/40 dev.jsonl and test.jsonl from labelled source files.",
    )
    parser.add_argument(
        "--sources",
        nargs="+",
        type=Path,
        default=[
            Path("data/labelled/loghub_labelled.jsonl"),
            Path("data/labelled/cicids2017_alerts.jsonl"),
            Path("data/labelled/synthetic_alerts.jsonl"),
        ],
        help="Source LabelledAlert JSONL files used with --build-splits.",
    )
    parser.add_argument(
        "--dev-out",
        type=Path,
        default=Path("data/labelled/dev.jsonl"),
        help="Dev split output path (default: data/labelled/dev.jsonl).",
    )
    parser.add_argument(
        "--test-out",
        type=Path,
        default=Path("data/labelled/test.jsonl"),
        help="Locked test split output path (default: data/labelled/test.jsonl).",
    )
    parser.add_argument(
        "--train-ratio",
        type=float,
        default=0.6,
        help="Fraction allocated to dev split (default: 0.6).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for stratified splitting (default: 42).",
    )
    parser.add_argument(
        "--force-rebuild-test",
        action="store_true",
        help="Allow overwriting an existing non-empty test.jsonl.",
    )
    return parser


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Run ``label_helper.py`` CLI and return exit code."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.build_splits:
        dev_count, test_count = build_splits_from_files(
            args.sources,
            dev_out=args.dev_out,
            test_out=args.test_out,
            train_ratio=args.train_ratio,
            seed=args.seed,
            force_rebuild_test=args.force_rebuild_test,
        )
        print(f"Wrote {dev_count} dev records -> {args.dev_out}; {test_count} test records -> {args.test_out}")
        return 0

    summary = run_interactive_labelling(args.input, args.output, limit=args.limit)
    print(
        f"Session complete: newly_labelled={summary['newly_labelled']}, "
        f"skipped={summary['skipped']}, total_input={summary['total_input']}"
    )
    return 0


def main() -> None:
    """Entry point for ``python scripts/label_helper.py``."""
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
