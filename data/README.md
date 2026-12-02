# Data Guide

> **Rule:** `data/raw/` is git-ignored and never committed. `data/labelled/test.jsonl` is **LOCKED** for final evaluation — never tune prompts, thresholds, or models on it.

## Raw Datasets (`data/raw/`, local only)

1. **LogHub OpenSSH (`SSH.log` and `OpenSSH_2k.log`)**
   - **Time span / real years:** `2017-12-10` to `2018-01-07` (`SSH.log`, 655,147 lines; rolls over from `Dec` 2017 to `Jan` 2018 at line 302,278). `OpenSSH_2k.log` is a 2,000-line sample from `2017-12-10`.
   - **Ingestion:** `python -m soc_agent.ingestion.cli data/raw/SSH.log --year 2017 --dataset loghub --out ...`
   - **Observed counts (`SSH.log`):** 244,354 parsed `LogEvent`s -> 4,206 windowed `Alert`s (1,642 in 2017, 2,564 in 2018; 4,186 `ssh_failed_login_burst`, 20 `ssh_login_after_failures`).
   - **Sampled for manual labelling (`data/labelled/loghub_unlabelled.jsonl`):** 120 unlabelled windows (all 20 `ssh_login_after_failures` + 50 bursts from 2017 + 50 bursts from 2018, seed 42).

2. **CICIDS2017 TrafficLabelling (`data/raw/TrafficLabelling/`)**
   - **Files used:**
     - `Tuesday-WorkingHours.pcap_ISCX.csv` (**real date:** `2017-07-04`, 445,909 flow rows; filtered to `SSH-Patator` [5,897] and `BENIGN` [432,074], ignoring `FTP-Patator` [7,938]).
     - `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` (**real date:** `2017-07-07`, 286,467 flow rows; `PortScan` [158,930] and `BENIGN` [127,537]).
   - **Timestamp notes:** CSV headers have leading spaces (stripped during chunked streaming), timestamps omit seconds (`DD/MM/YYYY H:MM`), and WorkingHours afternoon hours `1..7` omit AM/PM (shifted +12h to `13..19` UTC-tagged wall-clock). Negative `Flow Duration` values (CICFlowMeter artifact) are clamped to `0` for duration stats and counted in `negative_duration_count`.
   - **Windowing & gold label rule:** Flows are grouped by `(src_ip, 60s tumbling window)`. A window is labelled `true_positive` if `attack_flow_ratio >= 0.5` (at least 50% of flows in the window are attack-labelled), else `false_positive` (`benign`). Original per-label counts remain in `alert.features["flow_label_counts"]` for traceability.
   - **Sampled output (`data/labelled/cicids2017_alerts.jsonl`):** 270 `LabelledAlert`s (63 `ssh_bruteforce` [`T1110`], 27 `port_scan` [`T1046`], 180 `benign` stratified between higher-activity hard negatives and routine windows; seed 42).

3. **Synthetic Dataset (`data/labelled/synthetic_sshd.log`, `data/labelled/synthetic_alerts.jsonl`)**
   - Generated deterministically by `python scripts/generate_synthetic_logs.py --seed 42` (`source_dataset="synthetic"`, base year `2026`).
   - **69 `LabelledAlert`s:** 20 SSH brute-force bursts (`T1110`), 15 port scans (`T1046`), and 34 benign look-alikes (12 mistyped password then success, 10 repeated backup logins, 12 admin subnet health scans).
   - Used as sanity checks and hard negatives; headline evaluation metrics always come from real data (`loghub` + `cicids2017`).

## Manual Labelling Workflow (LogHub)

LogHub data is **never** auto-labelled with rules. Label `data/labelled/loghub_unlabelled.jsonl` interactively:

```bash
python scripts/label_helper.py \
    --input data/labelled/loghub_unlabelled.jsonl \
    --output data/labelled/loghub_labelled.jsonl
```

Progress is saved after every item (press `q` or `Ctrl+C` to stop, and re-run the same command to resume). Once labelled, rebuild the ~60/40 stratified `dev.jsonl` / `test.jsonl` splits:

```bash
python scripts/label_helper.py --build-splits --force-rebuild-test
```

Current splits (`dev.jsonl`: 203 records, `test.jsonl`: 136 records) contain `cicids2017` + `synthetic` and will include `loghub` once `loghub_labelled.jsonl` is created.
