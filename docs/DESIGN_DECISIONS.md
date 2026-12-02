# Design Decisions

## Phase 1: SSH Auth-Log Ingestion

### 1. Required `source_dataset` and nullable `dst_ip` / `user` on `Alert`
- **Decision:** Added `source_dataset: Literal["loghub", "cicids2017", "synthetic"]` to `Alert` and changed `dst_ip` and `user` from required `str` to `str | None = None`.
- **Alternatives:** Defaulting missing `dst_ip` / `user` to `""`, or storing dataset origin only inside `features`.
- **Why:** First-class `source_dataset` enforces the project's per-dataset evaluation rule at schema validation time, and `None` cleanly distinguishes "absent in SSH auth logs" from an actual empty string.

### 2. Attempt counting without double-counting (`failed_count`, `invalid_user_count`, `max_attempts_exceeded`)
- **Decision:** `failed_count` counts `ssh_failed_login` lines only; `invalid_user_count` counts `ssh_invalid_user` lines only; `ssh_max_attempts` is recorded as a boolean feature `max_attempts_exceeded` and is not added to `failed_count`. A window triggers if `failed_count >= min_failures`, `invalid_user_count >= min_failures`, or `success_after_failure` is `True`.
- **Alternatives:** Summing `ssh_failed_login` + `ssh_invalid_user` + `ssh_max_attempts` into a single `failed_count`.
- **Why:** OpenSSH often logs both `Invalid user ...` and `Failed password for invalid user ...` for a single login attempt; keeping the counters disjoint avoids silently inflating attempt counts.

### 3. Syslog timestamps assumed UTC with explicit `default_year` (known year-rollover limitation)
- **Decision:** Classic syslog timestamps (`"Nov 25 10:12:01"`) are parsed using an explicit `default_year` parameter/CLI flag and assumed to be UTC; ISO 8601 timestamps are normalized to UTC.
- **Alternatives:** Inferring the year from local file mtime or detecting Dec->Jan rollover heuristically.
- **Why:** Explicit `default_year` is simple and deterministic across machines and CI. Year rollover inside a single classic-syslog file (Dec 31 -> Jan 1) is accepted as a known limitation for Phase 1.

### 4. `Alert.timestamp` set to window start (`first_seen`)
- **Decision:** `Alert.timestamp` is set to `first_seen` (the timestamp of the earliest event in the triggered window), and `id` is `sha256(f"{src_ip}|{first_seen.isoformat()}")[:24]`.
- **Alternatives:** Setting `Alert.timestamp` to `last_seen` or ingestion time.
- **Why:** Using `first_seen` keeps both `Alert.timestamp` and `Alert.id` deterministic across re-runs regardless of when ingestion executes.

### 5. Non-overlapping consumed windows and leading accepted-login handling
- **Decision:** Events are grouped by `src_ip` and sorted by `(timestamp, original_index)`. Standalone `ssh_accepted_login` events do not anchor a window; once a window `[window_start, window_start + window_seconds]` triggers, all events in that window are consumed (`i = j`).
- **Alternatives:** Pure sliding windows that emit one alert per event offset, or fixed calendar-aligned buckets.
- **Why:** Consuming triggered windows guarantees no event is double-counted across alerts while staying aligned to when suspicious activity actually began, and skipping leading `ssh_accepted_login` prevents benign earlier logins from being pulled into a later failure burst.

### 6. `attempts_per_minute` normalized over `window_seconds`
- **Decision:** Computed `attempts_per_minute` as `round(failed_count / (window_seconds / 60.0), 4)`.
- **Alternatives:** Dividing by `(last_seen - first_seen)` elapsed seconds.
- **Why:** Dividing by the configured window length avoids divide-by-zero or artificial rate spikes (e.g., 120/min) when two mistyped passwords occur within the same second.
