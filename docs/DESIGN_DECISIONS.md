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

## Phase 2: Data Tooling

### 7. `LabelledAlert` schema in `src/soc_agent/schemas.py`
- **Decision:** Added `AttackClass` (`"ssh_bruteforce" | "port_scan" | "benign" | "other"`) and `LabelledAlert` wrapping `Alert`, `source_dataset`, `verdict`, `attack_class`, `mitre_technique_id`, `label_source`, and `notes`, with a validator enforcing `source_dataset == alert.source_dataset`.
- **Alternatives:** Keeping gold labels in separate parallel CSV/JSON dicts keyed by `alert_id`.
- **Why:** Bundling the `Alert` and its gold label in one validated Pydantic record prevents ID-join drift across splits and evaluation scripts.

### 8. Classic syslog year rollover on month wrap (`parse_auth_lines`)
- **Decision:** Added stateful month tracking (`rollover_year=True` by default) to `parse_auth_lines` across any classic syslog timestamp prefix; whenever the month number decreases between consecutive lines (e.g. `Dec` -> `Jan`), `current_year` increments by 1.
- **Alternatives:** Inferring year per line from file mtime or requiring pre-split annual log files.
- **Why:** Real LogHub `SSH.log` spans Dec 10, 2017 to Jan 7, 2018 in a single file; tracking month wrap across all syslog prefixes (including non-auth lines at the boundary) keeps timestamps monotonic and deterministic.

### 9. CICIDS2017 60-second tumbling windows, 12h PM adjustment, and `>= 50%` window label rule
- **Decision:** Stream CICIDS2017 CSVs in 50,000-row chunks, strip header whitespace, filter to allowed labels (`SSH-Patator`, `PortScan`, `BENIGN` — ignoring `FTP-Patator`), shift WorkingHours hours `1..7` by `+12h` (`adjust_pm=True`), clamp negative `Flow Duration` values to `0.0` (while recording `negative_duration_count`), group by `(src_ip, 60s tumbling window)`, set `Alert.event_type = "netflow_window"`, keep `flow_label_counts` in `Alert.features`, and assign `true_positive` when `attack_flow_ratio >= 0.5` (else `false_positive`).
- **Alternatives:** 300-second windows (which collapsed CICIDS2017 attacks into only 26 windows total), keeping `1..7` as 01:00–07:00 AM, or labelling a window as attack on any single attack flow (`> 0%`).
- **Why:** CICIDS2017 CSV timestamps have 1-minute resolution without seconds or AM/PM; 60s windows preserve 90 distinct attack windows (63 `SSH-Patator`, 27 `PortScan`), PM adjustment keeps afternoon flows in chronological afternoon order, neutral `event_type` avoids leaking labels during inference, and the `>= 50%` majority rule prevents a single stray labelled flow from flipping a predominantly benign window while preserving exact `flow_label_counts` for auditability.

### 10. Stratified `dev.jsonl` / `test.jsonl` splits and locked-test guard in `scripts/label_helper.py`
- **Decision:** `scripts/label_helper.py` flushes and fsyncs each human label immediately after entry, skips already-labelled `alert.id`s on resume, and provides `--build-splits` for a deterministic seeded ~60/40 stratified split by `(source_dataset, verdict, attack_class)` while refusing to overwrite a non-empty `test.jsonl` unless `--force-rebuild-test` is explicitly passed.
- **Alternatives:** Batching labels in memory until exit, or silently regenerating `test.jsonl` on every run.
- **Why:** Per-item fsync guarantees zero lost work if the student stops mid-session, and the overwrite guard protects the locked test split from accidental mutation.

## Phase 3: Knowledge Base (MITRE ATT&CK + ChromaDB)

### 11. Support both STIX v18+ detection strategies (`detects`) and legacy `x_mitre_detection`
- **Decision:** `stix_loader.py` extracts detection text from both `x_mitre_detection` (legacy) and `detects` relationships linked to `x-mitre-detection-strategy` and `x-mitre-analytic` objects (STIX v18+), while skipping revoked and deprecated objects.
- **Alternatives:** Reading only `x_mitre_detection`.
- **Why:** The current `mitre-attack/attack-stix-data` Enterprise bundle has 0 active techniques with `x_mitre_detection` populated and stores all 706 detection definitions in `x-mitre-detection-strategy` + `x-mitre-analytic` objects.

### 12. Truncated embedding document layout and local-cache-first `sentence-transformers`
- **Decision:** `TechniqueChunk.to_document_text()` puts `id`, `name`, `tactics`, and bounded `description`/`detection`/`mitigations` sections (900/700/500 chars) first, and `SentenceTransformerEmbedder` tries `local_files_only=True` before falling back to network download.
- **Alternatives:** Embedding untruncated 4,000+ character descriptions or allowing HuggingFace Hub network checks on every load.
- **Why:** `all-MiniLM-L6-v2` truncates past ~256 tokens, so putting detection and mitigations after huge descriptions would drop them; local-cache-first avoids HuggingFace network retries in offline tests and restricted networks.

### 13. Lightweight JSON ID cache for `attack_ids()` and feature-only `build_query(alert)`
- **Decision:** Persist active technique IDs to `data/kb/attack_ids.json` during indexing (with direct STIX fallback) so `attack_ids()` never imports `sentence-transformers` or ChromaDB, and build retrieval queries strictly from `source`, `event_type`, and non-PII numeric/port/protocol features.
- **Alternatives:** Querying ChromaDB `collection.get()` for IDs, or passing `alert.raw` / `top_usernames` into the semantic query.
- **Why:** Validating LLM-proposed technique IDs in Phase 5 must be fast and model-free, and excluding `raw`, `user`, `host`, and CICIDS label columns prevents prompt-injection strings or ground-truth leakage from influencing retrieval.

## Phase 4: Baselines (Rules + Scikit-Learn)

### 14. Optional `mitre_technique` on `TriageReport`
- **Decision:** Changed `TriageReport.mitre_technique` from required `MitreTechnique` to `MitreTechnique | None = None`.
- **Alternatives:** Keeping `mitre_technique` required and emitting a sentinel `MitreTechnique(id="NONE", name="Benign")` for false positives.
- **Why:** Aligns `TriageReport` with `LabelledAlert.mitre_technique_id: str | None`, avoids polluting MITRE technique IDs with a fake `"NONE"` ID that does not exist in `attack_ids()`, and keeps Phase 5 schema + ATT&CK validation clean.

### 15. Strict allowlist feature extraction with zero identifiers or label leakage
- **Decision:** Both `RulesBaseline` and `MLBaseline` read only an explicit allowlist of numeric, boolean, and sensor/event-type features (`ALL_FEATURE_COLUMNS` in `src/soc_agent/baselines/features.py`) and strictly exclude `src_ip`, `dst_ip`, `host`, `user`, `raw`, `id`, `timestamp`, `source_dataset`, `flow_label_counts`, `attack_flow_ratio`, `source_file`, `scenario_tag`, `top_usernames`, `first_seen`, and `last_seen`.
- **Alternatives:** Auto-vectorizing all keys in `Alert.features` or including `src_ip` / `host` / `source_file`.
- **Why:** CICIDS2017 attacks originate from a single lab IP (`172.16.0.1`) and are separated by capture CSV (`source_file`), while `flow_label_counts`, `attack_flow_ratio`, and `scenario_tag` directly encode ground truth; an explicit allowlist prevents any shortcut or label leakage by construction.

### 16. Joint `(verdict, mitre_technique_id)` classification and `LogisticRegression` vs `RandomForestClassifier` CV selection
- **Decision:** Encode the ML target as `f"{verdict}|{mitre_technique_id or 'NONE'}"`, compare `LogisticRegression` (`C in {0.1, 1.0, 10.0}`) and `RandomForestClassifier` (`max_depth in {4, 8, None}`) via 5-fold `StratifiedKFold` CV macro-F1 on `data/labelled/dev.jsonl` only, and persist the winning pipeline (`LogisticRegression(C=1.0)`) via `joblib`.
- **Alternatives:** Training two separate models (binary verdict + technique classifier) or picking a tree model unconditionally without comparing against a linear baseline.
- **Why:** Joint classification produces calibrated probabilities for `(verdict, technique)` in one simple `scikit-learn` pipeline, and 5-fold CV on `dev.jsonl` keeps model selection disciplined and empirical while automatically adapting if new classes appear when LogHub labels are added.

## Phase 5A: Tools and LLM Infrastructure

### 17. Embedding system instructions into `contents` for Gemma models on Gemini API
- **Decision:** In `LLMClient._call_gemini`, pass `system_instruction` via `GenerateContentConfig` for Gemini models, but fold `system` into `contents` whenever `"gemma"` appears in the resolved model name (including `GEMINI_MODEL_ALT`).
- **Alternatives:** Always passing `system_instruction` to `GenerateContentConfig` regardless of model family, or dropping system instructions for Gemma.
- **Why:** Google AI Studio Gemma endpoints reject developer/system instructions with HTTP 400; folding `system` into `contents` preserves the security prompt and output contract across both `GEMINI_MODEL` and `GEMINI_MODEL_ALT`.

### 18. Calling Ollama via `httpx` `/api/chat` instead of adding the `ollama` Python package
- **Decision:** Implement `LLMClient._call_ollama` with `httpx.Client` (already in `pyproject.toml`) posting to `{OLLAMA_HOST}/api/chat`, and require `OLLAMA_MODEL` to be non-empty before initializing or calling the `ollama` backend.
- **Alternatives:** Installing and wrapping the `ollama` PyPI package.
- **Why:** Avoids an extra runtime dependency in the local environment, makes HTTP timeout/5xx/429 testing deterministic via `httpx.MockTransport`, and cleanly enforces the conditional `OLLAMA_MODEL` guard.

### 19. Mode-scoped disk cache for IP reputation and typed `"unavailable"` degradation
- **Decision:** Key `ip_reputation` disk cache entries by `(mode, normalized_ip)` where `mode` is `"abuseipdb"` or `"static_blocklist"`, cache only `status="ok"` results, and return typed Pydantic results with `status="unavailable"` (never raising) on timeouts, HTTP errors, SQLite locks, or missing files.
- **Alternatives:** Raising exceptions on tool failures or caching `"unavailable"` responses.
- **Why:** Mode-scoped keys prevent stale static-blocklist results from hiding AbuseIPDB lookups once an API key is added, skipping cache on errors lets transient timeouts recover, and non-raising tools keep the Phase 5B LangGraph pipeline resilient.

### 20. Recursive key-stripping + delimiter neutralization in `prompts.py`
- **Decision:** Strip `FORBIDDEN_LEAKAGE_KEYS` (case-insensitively and recursively through `Alert.features`), unwrap `LabelledAlert` to `.alert`, strip control characters and `</DATA>`/`</RAW_LOG>`/`<<<`/`>>>` escape tags, truncate fields (`user<=64`, `host<=64`, `raw<=1000`, `top_usernames<=10`), and place all log-derived text (including `related_events`) inside `<DATA>...</DATA>`.
- **Alternatives:** Serializing `Alert.model_dump()` directly or deleting only top-level `flow_label_counts`.
- **Why:** Prevents both accidental label leakage (`flow_label_counts`, `attack_flow_ratio`, `source_file`, `scenario_tag`, gold labels) and prompt-injection tag breakout from attacker-controlled log strings.

## Phase 5B: LangGraph Triage Agent & Batch Runner

### 21. Single-attempt SDK HTTP config in `LLMClient` so `LLMClient` owns retries and RPM
- **Decision:** Configure `genai.Client` with `HttpOptions(timeout=..., retry_options=HttpRetryOptions(attempts=1))` in `src/soc_agent/agent/llm.py`.
- **Alternatives:** Leaving `google-genai`'s default internal `tenacity` retries active alongside `LLMClient`'s retry loop.
- **Why:** Prevents hidden duplicate SDK retries from bypassing `RateLimiter` or blocking calls for >90s when an upstream model returns `503`/`504`.

### 22. Propagate `LLMError` out of `run_agent` instead of writing fallback rows on quota exhaustion
- **Decision:** Validation failures (bad JSON, Pydantic errors, hallucinated ATT&CK IDs) retry once and fall back to a `needs_review` (`needs_human=True`) `TriageReport`, whereas exhausted API/quota `LLMError`s propagate so `soc_agent.agent.run` stops cleanly without appending a record to `--out`.
- **Alternatives:** Writing a `needs_review` fallback record to `--out` on HTTP 429/503 quota errors.
- **Why:** Writing placeholder fallback records for quota errors would mark those alerts as "done" in `--out` and cause `--resume` to skip them once quota recovers.

### 23. Unwrap `LabelledAlert` at the `run_agent` / `run.py` boundary
- **Decision:** Allow `run_agent` and `load_alerts_jsonl` to accept either `Alert` or `LabelledAlert` and immediately unwrap `.alert` before entering the LangGraph state.
- **Alternatives:** Requiring callers to manually unwrap `dev.jsonl` records before invoking the agent or batch CLI.
- **Why:** Keeps `python -m soc_agent.agent.run --input data/labelled/dev.jsonl ...` ergonomic while ensuring gold-label fields never enter `AgentState` or prompts.

## Phase 5B Follow-Up

### 24. Same-dataset, strictly-earlier `related_events` and batch metadata seeding
- **Decision:** Added `source_dataset` filtering and strict `ts < ref_utc` enforcement (when `lookahead_minutes <= 0`) in `query_related_events`, passed `source_dataset=alert.source_dataset` from `graph.py`, and made `run_batch(..., use_tools=True)` call `upsert_alert_events` with unwrapped `Alert` records (metadata/features only, no gold labels).
- **Alternatives:** Relying on an externally pre-populated SQLite DB or allowing `ts <= ref_utc` across all datasets.
- **Why:** Prevents cross-dataset contamination (e.g., `synthetic` leaking into `cicids2017`), excludes same-timestamp/future alerts by construction, and ensures `related_events` is populated during batch runs without storing any gold labels.

### 25. `PROMPT_VERSION` in `DiskLLMCache` keys and `AgentRun`, plus `LLM_TIMEOUT_S` in `.env`
- **Decision:** Defined `PROMPT_VERSION = "v1.0"` in `src/soc_agent/agent/prompts.py`, included it in `DiskLLMCache.make_key(...)` and `AgentRun.prompt_version`, and added `LLM_TIMEOUT_S` (default `60.0`) to `Settings` and `LLMClient`.
- **Alternatives:** Keying the cache only by `(model, system, user)` and hardcoding `timeout_seconds=60.0`.
- **Why:** Including `PROMPT_VERSION` invalidates stale cache entries cleanly on prompt revisions and records exact prompt provenance per `AgentRun`; `LLM_TIMEOUT_S` lets slow/free-tier endpoints be tuned via `.env`.

## Step 0 + Phase 6A: Store, FastAPI Backend, Demo Data & Service Layer

### 26. Explicit RFC1918/internal `_PRIVATE_NETWORKS` and `"no_signal"` status in `ip_reputation`
- **Decision:** Return `status="no_signal"` (rather than `"ok"`) for private/internal IPs and for IPs absent from the local static blocklist when `ABUSEIPDB_API_KEY` is unset, while excluding RFC 5737 `TEST-NET` ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) from `_PRIVATE_NETWORKS`.
- **Alternatives:** Using Python 3.12's `ipaddress.is_private` directly (which flags `TEST-NET` documentation ranges as private) or keeping `"ok"` with `is_malicious=False` on blocklist misses.
- **Why:** Returning `"ok"` / `is_malicious=False` misled the LLM and telemetry into treating missing coverage as clean reputation, while excluding RFC 5737 `TEST-NET` preserves offline blocklist and synthetic external attacker fixtures.

### 27. Shared `alerts` table with `ON CONFLICT DO UPDATE` and SQLite window-function aggregations
- **Decision:** Keep a single `alerts` table in SQLite shared between `SOCStore` and `related_events` (migrating Phase 5 columns via `ALTER TABLE` if missing and updating `upsert_alert_events` to `ON CONFLICT DO UPDATE`), and compute all `GET /metrics/summary` aggregates—including `p50`/`p95` latency and `json_each` destination-port counts—in pure SQL.
- **Alternatives:** Maintaining a separate database for `related_events`, or loading all `triage_runs` rows into Python/pandas to compute percentiles and histograms.
- **Why:** One shared `alerts` table avoids dual-write drift during `POST /triage`, `ON CONFLICT DO UPDATE` preserves `raw`/`features_json`/`is_demo` on batch indexing, and SQL CTE/window queries keep dashboard reads fast and cacheable for Phase 6B.

### 28. Auto-seeding `SOCService(mode="demo")` backed by a deterministic `is_demo=True` store
- **Decision:** Keep the deterministic demo database generator in `src/soc_agent/store/demo_seed.py` (invoked by `scripts/seed_demo_data.py` and as a fallback in `SOCService(mode="demo")` if `demo_db_path` is absent), tag every row `is_demo=1`, and refuse to reset any DB containing `is_demo=0` rows.
- **Alternatives:** Committing a binary `data/demo_soc.sqlite3` file to git or shipping a separate JSON fixture parser for Demo Mode.
- **Why:** `*.sqlite3` is gitignored, so auto-seeding on first Demo Mode launch guarantees zero-setup offline UI execution while exercising the exact same SQL queries as production mode without risking real triage data.
