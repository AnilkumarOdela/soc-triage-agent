"""
soc_agent.ingestion.cicids2017
==============================
Chunked streaming converter from CICIDS2017 TrafficLabelling flow CSVs into
normalized ``Alert`` and ``LabelledAlert`` objects.

Flows are streamed in configurable chunks, column names are stripped of leading/trailing
whitespace, timestamps are parsed (handling missing seconds and 12h WorkingHours PM
ambiguity), and flows are aggregated by ``(src_ip, window_start)`` into tumbling windows.
Original flow label counts are preserved inside ``Alert.features["flow_label_counts"]``
for full traceability.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import math
import random
import unicodedata
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

from soc_agent.schemas import Alert, AttackClass, LabelledAlert, Verdict

REQUIRED_COLUMNS: frozenset[str] = frozenset(
    {
        "Source IP",
        "Destination IP",
        "Destination Port",
        "Protocol",
        "Timestamp",
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Label",
    }
)

MAX_RAW_LEN = 4096
MAX_SAMPLE_FLOWS = 5

DEFAULT_ALLOWED_LABELS: frozenset[str] = frozenset({"BENIGN", "SSH-Patator", "PortScan"})

_LABEL_TO_ATTACK: dict[str, tuple[AttackClass, str | None]] = {
    "SSH-Patator": ("ssh_bruteforce", "T1110"),
    "PortScan": ("port_scan", "T1046"),
}

_TIMESTAMP_FORMATS: tuple[str, ...] = (
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
)


def _strip_control_chars(value: str) -> str:
    """Remove ASCII and Unicode control characters from untrusted text."""
    return "".join(
        ch
        for ch in value
        if ord(ch) >= 32 and ord(ch) != 127 and not unicodedata.category(ch).startswith("C")
    )


def _validate_ip(ip_value: object) -> str | None:
    """Return canonical IPv4/IPv6 string or None if invalid."""
    if ip_value is None:
        return None
    text = str(ip_value).strip()
    if not text or text.lower() == "nan":
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _safe_int(value: object, default: int = 0) -> int:
    """Parse an integer safely from numeric/string CSV cells."""
    if value is None:
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(num):
        return default
    return int(num)


def parse_cicids_timestamp(ts_value: object, adjust_pm: bool = True) -> datetime | None:
    """
    Parse a CICIDS2017 CSV timestamp into a timezone-aware UTC datetime.

    CICIDS2017 TrafficLabelling CSVs use ``DD/MM/YYYY H:MM`` without seconds or AM/PM.
    During WorkingHours (08:30-17:30), hours ``1..7`` represent afternoon PM hours
    (``13..19``); when ``adjust_pm`` is True, those hours are shifted by +12 hours.
    """
    if ts_value is None:
        return None
    text = str(ts_value).strip()
    if not text or text.lower() == "nan":
        return None

    dt: datetime | None = None
    for fmt in _TIMESTAMP_FORMATS:
        try:
            dt = datetime.strptime(text, fmt)
            break
        except ValueError:
            continue
    if dt is None:
        return None

    if adjust_pm and 1 <= dt.hour <= 7:
        dt = dt + timedelta(hours=12)

    return dt.replace(tzinfo=timezone.utc)


def _window_floor(dt: datetime, window_seconds: int) -> datetime:
    """Floor a UTC datetime to a tumbling boundary of ``window_seconds``."""
    epoch = int(dt.timestamp())
    floored = epoch - (epoch % window_seconds)
    return datetime.fromtimestamp(floored, tz=timezone.utc)


def _deterministic_alert_id(src_ip: str, window_start: datetime) -> str:
    """Compute a deterministic 24-hex-char Alert ID for a CICIDS2017 window."""
    payload = f"cicids2017|{src_ip}|{window_start.isoformat()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


@dataclass
class _WindowAccumulator:
    """Lightweight streaming aggregate for one ``(src_ip, window_start)`` bucket."""

    src_ip: str
    window_start: datetime
    flow_count: int = 0
    dst_ports: set[int] = field(default_factory=set)
    dst_port_counts: Counter[int] = field(default_factory=Counter)
    dst_ips: set[str] = field(default_factory=set)
    dst_ip_counts: Counter[str] = field(default_factory=Counter)
    protocol_counts: Counter[int] = field(default_factory=Counter)
    label_counts: Counter[str] = field(default_factory=Counter)
    dur_count: int = 0
    dur_min: float = math.inf
    dur_max: float = 0.0
    dur_sum: float = 0.0
    dur_sum_sq: float = 0.0
    neg_dur_count: int = 0
    total_fwd_packets: int = 0
    total_bwd_packets: int = 0
    sample_flows: list[str] = field(default_factory=list)

    def add_flow(
        self,
        *,
        dst_ip: str | None,
        dst_port: int,
        protocol: int,
        duration_us: float,
        fwd_packets: int,
        bwd_packets: int,
        label: str,
        ts_str: str,
    ) -> None:
        """Accumulate a single flow row into the window statistics."""
        self.flow_count += 1
        if dst_port >= 0:
            self.dst_ports.add(dst_port)
            self.dst_port_counts[dst_port] += 1
        if dst_ip is not None:
            self.dst_ips.add(dst_ip)
            self.dst_ip_counts[dst_ip] += 1
        if protocol >= 0:
            self.protocol_counts[protocol] += 1
        self.label_counts[label] += 1

        if duration_us < 0:
            self.neg_dur_count += 1
            clamped_dur = 0.0
        else:
            clamped_dur = duration_us

        self.dur_count += 1
        if clamped_dur < self.dur_min:
            self.dur_min = clamped_dur
        if clamped_dur > self.dur_max:
            self.dur_max = clamped_dur
        self.dur_sum += clamped_dur
        self.dur_sum_sq += clamped_dur * clamped_dur

        self.total_fwd_packets += max(0, fwd_packets)
        self.total_bwd_packets += max(0, bwd_packets)

        if len(self.sample_flows) < MAX_SAMPLE_FLOWS:
            dst_display = dst_ip or "unknown"
            summary = _strip_control_chars(
                f"{ts_str} {self.src_ip} -> {dst_display}:{dst_port} "
                f"proto={protocol} dur_us={int(clamped_dur)} fwd={fwd_packets} bwd={bwd_packets}"
            )
            self.sample_flows.append(summary)

    def to_labelled_alert(
        self,
        *,
        window_seconds: int,
        attack_threshold: float,
        source_file: str,
    ) -> LabelledAlert:
        """Finalize this bucket into an ``Alert`` and its gold ``LabelledAlert``."""
        dur_min = self.dur_min if self.dur_count > 0 else 0.0
        dur_mean = (self.dur_sum / self.dur_count) if self.dur_count > 0 else 0.0
        variance = (
            max(0.0, (self.dur_sum_sq / self.dur_count) - (dur_mean * dur_mean))
            if self.dur_count > 0
            else 0.0
        )
        dur_std = math.sqrt(variance)

        top_dst_ip = (
            min(self.dst_ip_counts.items(), key=lambda item: (-item[1], item[0]))[0]
            if self.dst_ip_counts
            else None
        )
        top_dst_ports = [
            port
            for port, _ in sorted(
                self.dst_port_counts.items(), key=lambda item: (-item[1], item[0])
            )[:5]
        ]
        top_protocols = [
            proto
            for proto, _ in sorted(
                self.protocol_counts.items(), key=lambda item: (-item[1], item[0])
            )[:3]
        ]

        attack_flows = sum(cnt for lbl, cnt in self.label_counts.items() if lbl != "BENIGN")
        attack_ratio = (attack_flows / self.flow_count) if self.flow_count > 0 else 0.0

        verdict: Verdict
        attack_class: AttackClass
        mitre_id: str | None

        if attack_ratio >= attack_threshold:
            verdict = "true_positive"
            attack_label_counts = {
                lbl: cnt for lbl, cnt in self.label_counts.items() if lbl != "BENIGN"
            }
            dominant_attack = min(
                attack_label_counts.items(), key=lambda item: (-item[1], item[0])
            )[0]
            attack_class, mitre_id = _LABEL_TO_ATTACK.get(dominant_attack, ("other", None))
        else:
            verdict = "false_positive"
            attack_class = "benign"
            mitre_id = None

        flow_rate = round(self.flow_count / float(window_seconds), 4)
        ordered_labels = dict(sorted(self.label_counts.items()))

        alert = Alert(
            id=_deterministic_alert_id(self.src_ip, self.window_start),
            timestamp=self.window_start,
            source="netflow",
            source_dataset="cicids2017",
            host=top_dst_ip or "cicids2017-sensor",
            src_ip=self.src_ip,
            dst_ip=top_dst_ip,
            user=None,
            event_type="netflow_window",
            raw="\n".join(self.sample_flows)[:MAX_RAW_LEN],
            features={
                "flow_count": self.flow_count,
                "distinct_dst_ports": len(self.dst_ports),
                "distinct_dst_ips": len(self.dst_ips),
                "flow_rate_per_sec": flow_rate,
                "window_seconds": window_seconds,
                "duration_min_us": round(dur_min, 2),
                "duration_max_us": round(self.dur_max, 2),
                "duration_mean_us": round(dur_mean, 2),
                "duration_std_us": round(dur_std, 2),
                "negative_duration_count": self.neg_dur_count,
                "total_fwd_packets": self.total_fwd_packets,
                "total_bwd_packets": self.total_bwd_packets,
                "top_dst_ports": top_dst_ports,
                "top_protocols": top_protocols,
                "flow_label_counts": ordered_labels,
                "attack_flow_ratio": round(attack_ratio, 4),
                "source_file": source_file,
            },
        )

        return LabelledAlert(
            alert=alert,
            source_dataset="cicids2017",
            verdict=verdict,
            attack_class=attack_class,
            mitre_technique_id=mitre_id,
            label_source="cicids2017_flow_label",
        )


def convert_cicids_csv(
    csv_path: Path,
    *,
    allowed_labels: Iterable[str] = DEFAULT_ALLOWED_LABELS,
    window_seconds: int = 60,
    attack_threshold: float = 0.5,
    chunk_size: int = 50_000,
    adjust_pm: bool = True,
) -> list[LabelledAlert]:
    """
    Stream a CICIDS2017 TrafficLabelling CSV in chunks and build windowed ``LabelledAlert``s.

    Rows whose ``Label`` is not in ``allowed_labels`` (e.g. ``FTP-Patator`` when focusing on
    ``SSH-Patator`` and ``BENIGN``) are ignored before window aggregation.
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    if not 0.0 < attack_threshold <= 1.0:
        raise ValueError("attack_threshold must be in (0, 1]")
    if not csv_path.is_file():
        raise FileNotFoundError(f"CICIDS2017 CSV not found: {csv_path}")

    allowed = {lbl.strip() for lbl in allowed_labels}
    buckets: dict[tuple[str, datetime], _WindowAccumulator] = {}

    reader = pd.read_csv(
        csv_path,
        chunksize=chunk_size,
        usecols=lambda col: col.strip() in REQUIRED_COLUMNS,
        encoding="latin1",
        low_memory=False,
    )

    for chunk in reader:
        chunk.columns = [str(col).strip() for col in chunk.columns]
        if "Label" not in chunk.columns or "Source IP" not in chunk.columns:
            continue

        chunk["Label"] = chunk["Label"].astype(str).str.strip()
        filtered = chunk[chunk["Label"].isin(allowed)]
        if filtered.empty:
            continue

        src_ips = filtered["Source IP"].tolist()
        dst_ips = filtered["Destination IP"].tolist() if "Destination IP" in filtered else [None] * len(filtered)
        dst_ports = filtered["Destination Port"].tolist() if "Destination Port" in filtered else [0] * len(filtered)
        protocols = filtered["Protocol"].tolist() if "Protocol" in filtered else [0] * len(filtered)
        timestamps = filtered["Timestamp"].tolist() if "Timestamp" in filtered else [None] * len(filtered)
        durations = filtered["Flow Duration"].tolist() if "Flow Duration" in filtered else [0.0] * len(filtered)
        fwd_pkts = filtered["Total Fwd Packets"].tolist() if "Total Fwd Packets" in filtered else [0] * len(filtered)
        bwd_pkts = filtered["Total Backward Packets"].tolist() if "Total Backward Packets" in filtered else [0] * len(filtered)
        labels = filtered["Label"].tolist()

        for src_raw, dst_raw, port_raw, proto_raw, ts_raw, dur_raw, fwd_raw, bwd_raw, lbl in zip(
            src_ips, dst_ips, dst_ports, protocols, timestamps, durations, fwd_pkts, bwd_pkts, labels
        ):
            src_ip = _validate_ip(src_raw)
            if src_ip is None:
                continue
            ts = parse_cicids_timestamp(ts_raw, adjust_pm=adjust_pm)
            if ts is None:
                continue

            win_start = _window_floor(ts, window_seconds)
            key = (src_ip, win_start)
            acc = buckets.get(key)
            if acc is None:
                acc = _WindowAccumulator(src_ip=src_ip, window_start=win_start)
                buckets[key] = acc

            try:
                dur_val = float(dur_raw)
                if not math.isfinite(dur_val):
                    dur_val = 0.0
            except (TypeError, ValueError):
                dur_val = 0.0

            acc.add_flow(
                dst_ip=_validate_ip(dst_raw),
                dst_port=_safe_int(port_raw, default=-1),
                protocol=_safe_int(proto_raw, default=-1),
                duration_us=dur_val,
                fwd_packets=_safe_int(fwd_raw, default=0),
                bwd_packets=_safe_int(bwd_raw, default=0),
                label=lbl,
                ts_str=ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            )

    source_file = csv_path.name
    records = [
        acc.to_labelled_alert(
            window_seconds=window_seconds,
            attack_threshold=attack_threshold,
            source_file=source_file,
        )
        for acc in buckets.values()
    ]
    records.sort(key=lambda rec: (rec.alert.timestamp, rec.alert.src_ip, rec.alert.id))
    return records


def sample_cicids_records(
    records: Sequence[LabelledAlert],
    *,
    max_attack_per_class: int = 100,
    max_benign: int = 180,
    seed: int = 42,
) -> list[LabelledAlert]:
    """
    Deterministically downsample CICIDS2017 ``LabelledAlert`` records so committed data
    stays small while preserving all/most attack windows and diverse benign look-alikes.
    """
    rng = random.Random(seed)
    by_attack: dict[str, list[LabelledAlert]] = {}
    benign_hard: list[LabelledAlert] = []
    benign_routine: list[LabelledAlert] = []

    for rec in records:
        if rec.verdict == "true_positive":
            key = rec.attack_class or "other"
            by_attack.setdefault(key, []).append(rec)
        else:
            feats = rec.alert.features
            if (
                feats.get("flow_count", 0) >= 5
                or feats.get("distinct_dst_ports", 0) >= 3
                or feats.get("distinct_dst_ips", 0) >= 3
            ):
                benign_hard.append(rec)
            else:
                benign_routine.append(rec)

    selected: list[LabelledAlert] = []
    for key in sorted(by_attack):
        group = sorted(by_attack[key], key=lambda r: (r.alert.timestamp, r.alert.id))
        if len(group) > max_attack_per_class:
            group = rng.sample(group, max_attack_per_class)
        selected.extend(group)

    benign_hard.sort(key=lambda r: (r.alert.timestamp, r.alert.id))
    benign_routine.sort(key=lambda r: (r.alert.timestamp, r.alert.id))

    # Reserve up to half of the benign budget for higher-activity benign windows.
    hard_target = min(len(benign_hard), max_benign // 2)
    routine_target = min(len(benign_routine), max_benign - hard_target)
    # Top up with remaining hard negatives if routine is short, or vice versa.
    remaining = max_benign - hard_target - routine_target
    if remaining > 0 and len(benign_hard) > hard_target:
        extra = min(remaining, len(benign_hard) - hard_target)
        hard_target += extra
        remaining -= extra
    if remaining > 0 and len(benign_routine) > routine_target:
        routine_target += min(remaining, len(benign_routine) - routine_target)

    if hard_target > 0:
        selected.extend(rng.sample(benign_hard, hard_target) if len(benign_hard) > hard_target else benign_hard)
    if routine_target > 0:
        selected.extend(rng.sample(benign_routine, routine_target) if len(benign_routine) > routine_target else benign_routine)

    selected.sort(key=lambda r: (r.alert.timestamp, r.alert.src_ip, r.alert.id))
    return selected


def write_labelled_jsonl(records: Iterable[LabelledAlert], out_path: Path) -> int:
    """Write ``LabelledAlert`` objects as JSONL and return the count written."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(rec.model_dump_json() + "\n")
            count += 1
    return count


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for CICIDS2017 CSV conversion."""
    parser = argparse.ArgumentParser(
        prog="soc_agent.ingestion.cicids2017",
        description="Convert CICIDS2017 TrafficLabelling CSVs into sampled LabelledAlert JSONL.",
    )
    parser.add_argument(
        "csv_files",
        nargs="+",
        type=Path,
        help="Input CICIDS2017 CSV file(s).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output JSONL path.",
    )
    parser.add_argument(
        "--labels",
        nargs="+",
        default=sorted(DEFAULT_ALLOWED_LABELS),
        help="Flow labels to keep (default: BENIGN PortScan SSH-Patator).",
    )
    parser.add_argument(
        "--window-seconds",
        type=int,
        default=60,
        help="Tumbling window size in seconds (default: 60).",
    )
    parser.add_argument(
        "--attack-threshold",
        type=float,
        default=0.5,
        help="Minimum attack flow ratio to label a window true_positive (default: 0.5).",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=50_000,
        help="Pandas CSV chunk size (default: 50000).",
    )
    parser.add_argument(
        "--max-attack-per-class",
        type=int,
        default=100,
        help="Maximum sampled attack alerts per class (default: 100).",
    )
    parser.add_argument(
        "--max-benign",
        type=int,
        default=180,
        help="Maximum sampled benign alerts (default: 180).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for deterministic sampling (default: 42).",
    )
    parser.add_argument(
        "--no-sample",
        action="store_true",
        help="Write all converted windows without downsampling.",
    )
    return parser


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Run the CICIDS2017 converter CLI."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    all_records: list[LabelledAlert] = []
    for csv_path in args.csv_files:
        recs = convert_cicids_csv(
            csv_path,
            allowed_labels=args.labels,
            window_seconds=args.window_seconds,
            attack_threshold=args.attack_threshold,
            chunk_size=args.chunk_size,
        )
        all_records.extend(recs)

    if not args.no_sample:
        all_records = sample_cicids_records(
            all_records,
            max_attack_per_class=args.max_attack_per_class,
            max_benign=args.max_benign,
            seed=args.seed,
        )

    written = write_labelled_jsonl(all_records, args.out)
    counts = Counter(rec.attack_class for rec in all_records)
    print(f"Wrote {written} CICIDS2017 LabelledAlerts to {args.out}: {dict(sorted(counts.items()))}")
    return 0


def main() -> None:
    """Entry point for ``python -m soc_agent.ingestion.cicids2017``."""
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
