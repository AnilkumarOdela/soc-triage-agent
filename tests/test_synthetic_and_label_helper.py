"""Unit tests for seeded synthetic generator and interactive label_helper CLI."""
from __future__ import annotations

from pathlib import Path

import pytest

from scripts.generate_synthetic_logs import generate_synthetic_dataset
from scripts.label_helper import (
    build_splits_from_files,
    load_labelled_jsonl,
    run_interactive_labelling,
    stratified_dev_test_split,
)
from soc_agent.ingestion.alert_builder import build_alerts
from soc_agent.ingestion.auth_log import parse_auth_lines
from soc_agent.schemas import Alert, LabelledAlert


def test_generate_synthetic_dataset_is_deterministic_and_tagged() -> None:
    """Same seed produces identical sshd lines and synthetic LabelledAlerts across classes."""
    lines_a, recs_a = generate_synthetic_dataset(
        seed=42, n_bruteforce=3, n_mistyped=2, n_backup=2, n_portscan=2, n_admin_scan=2
    )
    lines_b, recs_b = generate_synthetic_dataset(
        seed=42, n_bruteforce=3, n_mistyped=2, n_backup=2, n_portscan=2, n_admin_scan=2
    )
    assert lines_a == lines_b
    assert [r.model_dump() for r in recs_a] == [r.model_dump() for r in recs_b]
    assert all(r.source_dataset == "synthetic" for r in recs_a)
    assert all(r.alert.source_dataset == "synthetic" for r in recs_a)

    classes = {r.attack_class for r in recs_a}
    assert classes == {"ssh_bruteforce", "port_scan", "benign"}

    techniques = {r.mitre_technique_id for r in recs_a if r.mitre_technique_id}
    assert techniques == {"T1110", "T1046"}

    # Verify generated sshd log lines parse cleanly back into Alerts
    parsed_events = parse_auth_lines(lines_a, default_year=2026)
    ssh_alerts = build_alerts(parsed_events, source_dataset="synthetic")
    assert len(ssh_alerts) == 7  # 3 bruteforce + 2 mistyped + 2 backup


def test_label_helper_interactive_save_and_resume(tmp_path: Path) -> None:
    """Labeller prompts, validates input, saves after each item, and resumes cleanly."""
    alerts = [
        Alert(
            id=f"loghub_{i}",
            timestamp="2017-12-10T06:55:46Z",
            source="auth_log",
            source_dataset="loghub",
            host="LabSZ",
            src_ip=f"198.51.100.{i}",
            event_type="ssh_failed_login_burst",
            raw=f"Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 198.51.100.{i} port 22 ssh2",
            features={"failed_count": 5 + i},
        )
        for i in range(1, 4)
    ]
    in_path = tmp_path / "unlabelled.jsonl"
    out_path = tmp_path / "labelled.jsonl"
    in_path.write_text("\n".join(a.model_dump_json() for a in alerts) + "\n", encoding="utf-8")

    # Session 1: invalid verdict retry -> label item 1 as tp/T1110 -> skip item 2 -> quit before 3
    answers_1 = iter(
        [
            "bogus",  # invalid verdict -> reprompt
            "tp",  # verdict
            "1",  # ssh_bruteforce
            "badid",  # invalid MITRE ID -> reprompt
            "t1110",  # valid lowercase -> normalized to T1110
            "brute force test",  # note
            "s",  # skip item 2
            "q",  # quit on item 3
        ]
    )
    printed: list[str] = []
    summary_1 = run_interactive_labelling(
        in_path,
        out_path,
        input_fn=lambda _prompt: next(answers_1),
        output_fn=printed.append,
    )
    assert summary_1["newly_labelled"] == 1
    assert summary_1["skipped"] == 1
    saved_1 = load_labelled_jsonl(out_path)
    assert len(saved_1) == 1
    assert saved_1[0].alert.id == "loghub_1"
    assert saved_1[0].verdict == "true_positive"
    assert saved_1[0].mitre_technique_id == "T1110"
    assert saved_1[0].notes == "brute force test"

    # Session 2 (resume): item 1 must be skipped automatically; label items 2 and 3
    answers_2 = iter(
        [
            "fp",  # item 2 verdict -> default benign / none
            "",  # default class benign
            "",  # default technique None
            "",  # no note
            "nr",  # item 3 verdict
            "4",  # other
            "none",  # no technique
            "ambiguous",
        ]
    )
    summary_2 = run_interactive_labelling(
        in_path,
        out_path,
        input_fn=lambda _prompt: next(answers_2),
        output_fn=lambda _msg: None,
    )
    assert summary_2["already_labelled"] == 1
    assert summary_2["newly_labelled"] == 2
    saved_2 = load_labelled_jsonl(out_path)
    assert [r.alert.id for r in saved_2] == ["loghub_1", "loghub_2", "loghub_3"]
    assert saved_2[1].verdict == "false_positive"
    assert saved_2[1].mitre_technique_id is None
    assert saved_2[2].verdict == "needs_review"


def test_stratified_split_and_locked_test_guard(tmp_path: Path) -> None:
    """Stratified split preserves ~60/40 ratio per dataset and refuses overwriting locked test.jsonl."""
    _, recs = generate_synthetic_dataset(
        seed=7, n_bruteforce=10, n_mistyped=5, n_backup=5, n_portscan=10, n_admin_scan=5
    )
    src_path = tmp_path / "syn.jsonl"
    src_path.write_text("\n".join(r.model_dump_json() for r in recs) + "\n", encoding="utf-8")

    dev, test = stratified_dev_test_split(recs, train_ratio=0.6, seed=42)
    assert len(dev) + len(test) == len(recs)
    assert {r.alert.id for r in dev}.isdisjoint({r.alert.id for r in test})

    dev_out = tmp_path / "dev.jsonl"
    test_out = tmp_path / "test.jsonl"
    n_dev, n_test = build_splits_from_files([src_path], dev_out=dev_out, test_out=test_out)
    assert n_dev == len(dev)
    assert n_test == len(test)

    # Attempting to overwrite locked test_out without force flag raises FileExistsError
    with pytest.raises(FileExistsError):
        build_splits_from_files([src_path], dev_out=dev_out, test_out=test_out)

    # With force_rebuild_test=True it succeeds
    n_dev2, n_test2 = build_splits_from_files(
        [src_path], dev_out=dev_out, test_out=test_out, force_rebuild_test=True
    )
    assert (n_dev2, n_test2) == (n_dev, n_test)
