# Phase Log

## Phase 1: SSH Auth-Log Ingestion

- **Status:** Completed
- **What was built:**
  - Updated `src/soc_agent/schemas.py`: added required `source_dataset` (`"loghub" | "cicids2017" | "synthetic"`) to `Alert` and made `dst_ip` and `user` optional (`str | None = None`).
  - Created `src/soc_agent/ingestion/auth_log.py`: `LogEvent` Pydantic v2 model, control-character stripping and length truncation (`user` <= 64, `raw` <= 512, `host` <= 255), classic syslog and ISO 8601 UTC timestamp parsing, `ipaddress` IP validation, and `parse_auth_line` / `parse_auth_lines` for all 5 SSH event types.
  - Created `src/soc_agent/ingestion/alert_builder.py`: deterministic per-IP sliding windowing (`window_seconds=300`, `min_failures=2`), no double-counting across triggered windows, deterministic SHA-256 alert IDs, `Alert.timestamp = first_seen` (window start), and extracted numeric/categorical features (`failed_count`, `unique_users`, `invalid_user_count`, `success_after_failure`, `max_attempts_exceeded`, `window_seconds`, `first_seen`, `last_seen`, `attempts_per_minute`, `top_usernames`, `distinct_src_ports`).
  - Created `src/soc_agent/ingestion/cli.py`: `python -m soc_agent.ingestion.cli` exporting JSONL `Alert` records.
  - Created `tests/fixtures/auth_sample.log` (55 synthetic lines) and tests in `tests/test_schemas.py`, `tests/test_auth_log.py`, `tests/test_alert_builder.py`.
- **What was tested:**
  - `pytest -v` passed all 51 unit tests covering schema validation, all 5 `sshd` event types (including portless LogHub `Invalid user` and `Connection closed` lines), syslog + ISO timestamps, unknown/malformed line handling, invalid IP -> `None`, control-character stripping, truncation, prompt-injection username safety, sliding windowing, benign vs. brute-force vs. clean login vs. slow multi-window scenarios, deterministic IDs/ordering, and CLI JSONL output.
  - Verified CLI manually on `tests/fixtures/auth_sample.log` (53 events from 55 lines -> 5 alerts) and `data/raw/OpenSSH_2k.log` (666 events from 2000 lines -> 17 alerts).
- **Known weaknesses:**
  - Classic syslog timestamps lack year and timezone metadata; assumed UTC and a single `--year` (a log file crossing Dec 31 -> Jan 1 will misorder across the year rollover).
  - Non-overlapping greedy window consumption can split a continuous attack right on a fixed 5-minute boundary instead of merging adjacent bursts.
  - Regex patterns cover the 5 core OpenSSH auth messages and ignore other PAM/sshd/key-mismatch formats (e.g., `PAM: authentication failure`, `Connection reset by`, or `rhost=` lines in some LogHub Linux logs).
- **Open questions:**
  - None.
