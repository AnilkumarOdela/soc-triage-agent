"""
scripts.generate_synthetic_logs
===============================
Seeded, deterministic generator of synthetic ``sshd`` log lines and synthetic
``Alert`` / ``LabelledAlert`` records (all tagged ``source_dataset="synthetic"``).

Covers:
  - Benign look-alikes:
      1. Mistyped password then success (ssh auth log)
      2. Repeated backup / automation logins with occasional retry (ssh auth log)
      3. Admin scanning their own subnet for inventory/health checks (netflow)
  - Clearly labelled synthetic attacks:
      1. SSH brute-force bursts / credential stuffing (T1110)
      2. Port scans (T1046)

Usage:
    python scripts/generate_synthetic_logs.py --seed 42 \
        --log-out data/labelled/synthetic_sshd.log \
        --out data/labelled/synthetic_alerts.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import random
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from soc_agent.ingestion.alert_builder import build_alerts
from soc_agent.ingestion.auth_log import parse_auth_lines
from soc_agent.schemas import Alert, AttackClass, LabelledAlert, Verdict

_DEFAULT_START = datetime(2026, 1, 10, 9, 0, 0, tzinfo=timezone.utc)

_COMMON_ATTACK_USERS = ("root", "admin", "test", "oracle", "ubuntu", "postgres", "guest", "user")
_CORP_USERS = ("alice", "bob", "charlie", "dana", "evan", "fiona")
_BACKUP_USERS = ("backup", "svc-deploy", "ansible")


@dataclass(frozen=True)
class _ScenarioSpec:
    """Ground-truth metadata for a generated synthetic scenario."""

    verdict: Verdict
    attack_class: AttackClass
    mitre_technique_id: str | None
    note: str


def _fmt_syslog(dt: datetime) -> str:
    """Format a UTC datetime as a classic syslog timestamp (e.g. 'Jan 10 09:05:01')."""
    day = f"{dt.day:2d}"
    return f"{dt.strftime('%b')} {day} {dt.strftime('%H:%M:%S')}"


def _generate_sshd_scenarios(
    rng: random.Random,
    *,
    n_bruteforce: int,
    n_mistyped: int,
    n_backup: int,
    start_time: datetime,
) -> tuple[list[str], dict[str, _ScenarioSpec]]:
    """Generate deterministic sshd log lines and per-IP ground-truth specs."""
    lines: list[tuple[datetime, str]] = []
    ip_specs: dict[str, _ScenarioSpec] = {}
    cursor = start_time

    # 1. Benign look-alike: mistyped password then success
    for idx in range(n_mistyped):
        src_ip = f"10.20.{1 + (idx // 200)}.{10 + (idx % 200)}"
        host = f"bastion-0{(idx % 2) + 1}"
        user = rng.choice(_CORP_USERS)
        pid = 10000 + idx * 10
        t = cursor
        failures = rng.randint(2, 4)
        for step in range(failures):
            port = rng.randint(41000, 60000)
            lines.append(
                (
                    t,
                    f"{_fmt_syslog(t)} {host} sshd[{pid + step}]: "
                    f"Failed password for {user} from {src_ip} port {port} ssh2",
                )
            )
            t += timedelta(seconds=rng.randint(5, 18))
        port = rng.randint(41000, 60000)
        method = rng.choice(("password", "publickey"))
        lines.append(
            (
                t,
                f"{_fmt_syslog(t)} {host} sshd[{pid + failures}]: "
                f"Accepted {method} for {user} from {src_ip} port {port} ssh2",
            )
        )
        ip_specs[src_ip] = _ScenarioSpec(
            verdict="false_positive",
            attack_class="benign",
            mitre_technique_id=None,
            note="synthetic_benign_mistyped_then_success",
        )
        cursor += timedelta(minutes=7)

    # 2. Benign look-alike: repeated backup / automation logins
    for idx in range(n_backup):
        src_ip = f"10.30.{1 + (idx // 200)}.{20 + (idx % 200)}"
        host = f"db-0{(idx % 3) + 1}"
        user = rng.choice(_BACKUP_USERS)
        pid = 20000 + idx * 10
        t = cursor
        # Two quick key retries followed by accepted publickey across a couple jobs
        for step in range(2):
            port = rng.randint(35000, 50000)
            lines.append(
                (
                    t,
                    f"{_fmt_syslog(t)} {host} sshd[{pid + step}]: "
                    f"Failed password for {user} from {src_ip} port {port} ssh2",
                )
            )
            t += timedelta(seconds=rng.randint(2, 6))
        for job in range(rng.randint(2, 4)):
            port = rng.randint(35000, 50000)
            lines.append(
                (
                    t,
                    f"{_fmt_syslog(t)} {host} sshd[{pid + 3 + job}]: "
                    f"Accepted publickey for {user} from {src_ip} port {port} ssh2",
                )
            )
            t += timedelta(seconds=rng.randint(10, 30))
        ip_specs[src_ip] = _ScenarioSpec(
            verdict="false_positive",
            attack_class="benign",
            mitre_technique_id=None,
            note="synthetic_benign_repeated_backup_login",
        )
        cursor += timedelta(minutes=7)

    # 3. Synthetic attack: SSH brute force bursts (T1110)
    for idx in range(n_bruteforce):
        src_ip = f"198.51.100.{10 + idx}"
        host = f"bastion-0{(idx % 2) + 1}"
        pid = 30000 + idx * 50
        t = cursor
        attempts = rng.randint(8, 22)
        for step in range(attempts):
            target_user = rng.choice(_COMMON_ATTACK_USERS)
            port = rng.randint(30000, 65000)
            is_invalid = target_user not in ("root", "admin")
            if is_invalid and step % 2 == 0:
                lines.append(
                    (
                        t,
                        f"{_fmt_syslog(t)} {host} sshd[{pid + step}]: "
                        f"Invalid user {target_user} from {src_ip} port {port}",
                    )
                )
            else:
                prefix = "invalid user " if is_invalid else ""
                lines.append(
                    (
                        t,
                        f"{_fmt_syslog(t)} {host} sshd[{pid + step}]: "
                        f"Failed password for {prefix}{target_user} from {src_ip} port {port} ssh2",
                    )
                )
            if step == attempts - 1 and attempts >= 12:
                lines.append(
                    (
                        t,
                        f"{_fmt_syslog(t)} {host} sshd[{pid + step}]: "
                        f"error: maximum authentication attempts exceeded for {target_user} "
                        f"from {src_ip} port {port} ssh2 [preauth]",
                    )
                )
                lines.append(
                    (
                        t,
                        f"{_fmt_syslog(t)} {host} sshd[{pid + step}]: "
                        f"Connection closed by authenticating user {target_user} "
                        f"{src_ip} port {port} [preauth]",
                    )
                )
            t += timedelta(seconds=rng.randint(1, 4))

        ip_specs[src_ip] = _ScenarioSpec(
            verdict="true_positive",
            attack_class="ssh_bruteforce",
            mitre_technique_id="T1110",
            note="synthetic_ssh_bruteforce_burst",
        )
        cursor += timedelta(minutes=7)

    lines.sort(key=lambda item: item[0])
    return [line for _, line in lines], ip_specs


def _generate_netflow_records(
    rng: random.Random,
    *,
    n_portscan: int,
    n_admin_scan: int,
    start_time: datetime,
) -> list[LabelledAlert]:
    """Generate deterministic synthetic netflow LabelledAlerts (port scan + admin scan)."""
    records: list[LabelledAlert] = []
    cursor = start_time + timedelta(hours=4)

    # Benign look-alike: admin scanning their own subnet for inventory / health checks
    for idx in range(n_admin_scan):
        src_ip = f"10.10.2.{15 + idx}"
        dst_ip = f"10.10.50.{10 + idx}"
        distinct_ips = rng.randint(12, 32)
        distinct_ports = rng.randint(2, 4)
        flow_count = distinct_ips * distinct_ports
        win_start = cursor
        alert_id = hashlib.sha256(
            f"synthetic|admin_scan|{src_ip}|{win_start.isoformat()}".encode("utf-8")
        ).hexdigest()[:24]
        ports = sorted(rng.sample([22, 80, 443, 9100], k=distinct_ports))
        raw_lines = [
            f"{win_start.isoformat()} {src_ip} -> 10.10.50.{host_oct}:{ports[0]} proto=6 dur_us=45000 fwd=3 bwd=2"
            for host_oct in range(1, min(6, distinct_ips + 1))
        ]
        alert = Alert(
            id=alert_id,
            timestamp=win_start,
            source="netflow",
            source_dataset="synthetic",
            host=dst_ip,
            src_ip=src_ip,
            dst_ip=dst_ip,
            user=None,
            event_type="netflow_window",
            raw="\n".join(raw_lines),
            features={
                "flow_count": flow_count,
                "distinct_dst_ports": distinct_ports,
                "distinct_dst_ips": distinct_ips,
                "flow_rate_per_sec": round(flow_count / 60.0, 4),
                "window_seconds": 60,
                "duration_min_us": 12000.0,
                "duration_max_us": 180000.0,
                "duration_mean_us": 52000.0,
                "duration_std_us": 24000.0,
                "negative_duration_count": 0,
                "total_fwd_packets": flow_count * 3,
                "total_bwd_packets": flow_count * 2,
                "top_dst_ports": ports,
                "top_protocols": [6],
                "scenario_tag": "admin_subnet_health_scan",
            },
        )
        records.append(
            LabelledAlert(
                alert=alert,
                source_dataset="synthetic",
                verdict="false_positive",
                attack_class="benign",
                mitre_technique_id=None,
                label_source="synthetic_generator",
                notes="synthetic_benign_admin_subnet_scan",
            )
        )
        cursor += timedelta(minutes=2)

    # Synthetic attack: PortScan (T1046)
    for idx in range(n_portscan):
        src_ip = f"203.0.113.{20 + idx}"
        dst_ip = f"10.10.50.{50 + (idx % 3)}"
        distinct_ports = rng.randint(80, 450)
        distinct_ips = rng.randint(1, 2)
        flow_count = distinct_ports * distinct_ips
        win_start = cursor
        alert_id = hashlib.sha256(
            f"synthetic|portscan|{src_ip}|{win_start.isoformat()}".encode("utf-8")
        ).hexdigest()[:24]
        top_ports = sorted(rng.sample(range(20, 1024), k=5))
        raw_lines = [
            f"{win_start.isoformat()} {src_ip} -> {dst_ip}:{port} proto=6 dur_us=42 fwd=1 bwd=1"
            for port in top_ports
        ]
        alert = Alert(
            id=alert_id,
            timestamp=win_start,
            source="netflow",
            source_dataset="synthetic",
            host=dst_ip,
            src_ip=src_ip,
            dst_ip=dst_ip,
            user=None,
            event_type="netflow_window",
            raw="\n".join(raw_lines),
            features={
                "flow_count": flow_count,
                "distinct_dst_ports": distinct_ports,
                "distinct_dst_ips": distinct_ips,
                "flow_rate_per_sec": round(flow_count / 60.0, 4),
                "window_seconds": 60,
                "duration_min_us": 15.0,
                "duration_max_us": 850.0,
                "duration_mean_us": 65.0,
                "duration_std_us": 90.0,
                "negative_duration_count": 0,
                "total_fwd_packets": flow_count,
                "total_bwd_packets": flow_count,
                "top_dst_ports": top_ports,
                "top_protocols": [6],
                "scenario_tag": "external_port_scan",
            },
        )
        records.append(
            LabelledAlert(
                alert=alert,
                source_dataset="synthetic",
                verdict="true_positive",
                attack_class="port_scan",
                mitre_technique_id="T1046",
                label_source="synthetic_generator",
                notes="synthetic_port_scan",
            )
        )
        cursor += timedelta(minutes=2)

    return records


def generate_synthetic_dataset(
    *,
    seed: int = 42,
    n_bruteforce: int = 20,
    n_mistyped: int = 12,
    n_backup: int = 10,
    n_portscan: int = 15,
    n_admin_scan: int = 12,
    start_time: datetime = _DEFAULT_START,
) -> tuple[list[str], list[LabelledAlert]]:
    """
    Generate deterministic synthetic ``sshd`` log lines and gold ``LabelledAlert``s.

    Returns ``(log_lines, labelled_alerts)``. Every emitted record is tagged
    ``source_dataset="synthetic"``.
    """
    rng = random.Random(seed)
    log_lines, ip_specs = _generate_sshd_scenarios(
        rng,
        n_bruteforce=n_bruteforce,
        n_mistyped=n_mistyped,
        n_backup=n_backup,
        start_time=start_time,
    )

    events = parse_auth_lines(log_lines, default_year=start_time.year)
    ssh_alerts = build_alerts(events, source_dataset="synthetic", window_seconds=300, min_failures=2)

    labelled: list[LabelledAlert] = []
    for alert in ssh_alerts:
        spec = ip_specs[alert.src_ip]
        labelled.append(
            LabelledAlert(
                alert=alert,
                source_dataset="synthetic",
                verdict=spec.verdict,
                attack_class=spec.attack_class,
                mitre_technique_id=spec.mitre_technique_id,
                label_source="synthetic_generator",
                notes=spec.note,
            )
        )

    netflow_records = _generate_netflow_records(
        rng,
        n_portscan=n_portscan,
        n_admin_scan=n_admin_scan,
        start_time=start_time,
    )
    labelled.extend(netflow_records)
    labelled.sort(key=lambda rec: (rec.alert.timestamp, rec.alert.src_ip, rec.alert.id))
    return log_lines, labelled


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for the synthetic data generator."""
    parser = argparse.ArgumentParser(
        prog="generate_synthetic_logs",
        description="Generate deterministic synthetic sshd logs and LabelledAlert JSONL.",
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed (default: 42).")
    parser.add_argument(
        "--log-out",
        type=Path,
        default=Path("data/labelled/synthetic_sshd.log"),
        help="Path to write generated sshd log lines.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("data/labelled/synthetic_alerts.jsonl"),
        help="Path to write generated LabelledAlert JSONL.",
    )
    parser.add_argument("--bruteforce", type=int, default=20, help="SSH brute-force scenarios.")
    parser.add_argument("--mistyped", type=int, default=12, help="Mistyped-password benign scenarios.")
    parser.add_argument("--backup", type=int, default=10, help="Repeated-backup benign scenarios.")
    parser.add_argument("--portscan", type=int, default=15, help="Port-scan scenarios.")
    parser.add_argument("--admin-scan", type=int, default=12, help="Admin-subnet-scan benign scenarios.")
    return parser


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Execute synthetic dataset generation CLI and return exit code."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    log_lines, records = generate_synthetic_dataset(
        seed=args.seed,
        n_bruteforce=args.bruteforce,
        n_mistyped=args.mistyped,
        n_backup=args.backup,
        n_portscan=args.portscan,
        n_admin_scan=args.admin_scan,
    )

    args.log_out.parent.mkdir(parents=True, exist_ok=True)
    args.log_out.write_text("\n".join(log_lines) + "\n", encoding="utf-8")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(rec.model_dump_json() + "\n")

    print(
        f"Generated {len(log_lines)} sshd log lines -> {args.log_out}; "
        f"{len(records)} synthetic LabelledAlerts -> {args.out}"
    )
    return 0


def main() -> None:
    """CLI entry point."""
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
