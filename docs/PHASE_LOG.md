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

## Phase 2: Data Tooling

- **Status:** Completed
- **What was built:**
  - Updated `pyproject.toml` (added `pandas>=2.0`, `numpy>=1.26`) and `src/soc_agent/schemas.py` (added `AttackClass` and `LabelledAlert` with `source_dataset` consistency validation).
  - Updated `src/soc_agent/ingestion/auth_log.py` and `src/soc_agent/ingestion/cli.py`: added classic syslog month-wrap year rollover (`rollover_year=True` in `parse_auth_lines`) and line-by-line streaming in the CLI.
  - Created `src/soc_agent/ingestion/cicids2017.py`: chunked CSV reader stripping whitespace headers, parsing `DD/MM/YYYY H:MM` timestamps (with WorkingHours 1..7 PM adjustment), clamping negative CICFlowMeter durations, grouping by `(src_ip, 60s window)`, labelling via `attack_flow_ratio >= 0.5` while retaining `flow_label_counts` in `features`, and deterministic downsampling (`sample_cicids_records`).
  - Created `scripts/generate_synthetic_logs.py`: seeded generator (`--seed 42`) producing `sshd` log lines and `LabelledAlert`s tagged `synthetic` for SSH brute force (`T1110`), port scan (`T1046`), and benign look-alikes (mistyped password then success, repeated backup logins, admin subnet health scan).
  - Created `scripts/label_helper.py`: interactive terminal CLI displaying each unlabelled LogHub window (features + delimited raw lines), validating verdicts/attack classes/MITRE IDs, flushing/fsyncing after every item for stop/resume, and providing `--build-splits` for ~60/40 stratified `dev.jsonl`/`test.jsonl` creation with a locked-test overwrite guard.
  - Generated `data/labelled/cicids2017_alerts.jsonl` (270 records), `data/labelled/synthetic_sshd.log` (416 lines), `data/labelled/synthetic_alerts.jsonl` (69 records), `data/labelled/loghub_unlabelled.jsonl` (120 sampled windows from `SSH.log`), initial `data/labelled/dev.jsonl` (203) and `data/labelled/test.jsonl` (136), and documented dataset years/rules in `data/README.md`.
- **What was tested:**
  - `pytest -v` passed all 61 unit tests (`test_schemas.py`, `test_auth_log.py`, `test_alert_builder.py`, `test_cicids2017.py`, `test_synthetic_and_label_helper.py`), covering Dec->Jan rollover, CICIDS2017 header stripping/missing-seconds/PM-shift/chunking/50%-threshold/negative-duration/sampling, synthetic determinism, interactive save/resume, and stratified split locking.
  - Verified manually against real `data/raw/SSH.log` (655,147 lines -> 244,354 events -> 4,206 alerts across 2017-12-10 to 2018-01-07) and CICIDS2017 Tuesday + Friday CSVs (732,376 combined rows -> 270 sampled alerts).
- **Known weaknesses:**
  - `data/labelled/loghub_labelled.jsonl` is not populated yet because LogHub gold labels require manual review by the student via `scripts/label_helper.py`; current `dev.jsonl`/`test.jsonl` only contain `cicids2017` and `synthetic` until LogHub labelling is completed.
  - CICIDS2017 `WorkingHours` CSV timestamps lack seconds and AM/PM markers, so shifting hours `1..7` to `13..19` assumes daytime WorkingHours captures (disable via `adjust_pm=False` for 24h logs).
  - All CICIDS2017 attack flows (`SSH-Patator`, `PortScan`) originate from a single lab attacker IP (`172.16.0.1`), which models and baselines could overfit to if `src_ip` is used as a feature.
- **Open questions:**
  - None (student should label `data/labelled/loghub_unlabelled.jsonl` using `scripts/label_helper.py` before running Phase 4/7 real-LogHub evaluations).

## Phase 3: Knowledge Base (MITRE ATT&CK + ChromaDB)

- **Status:** Completed
- **What was built:**
  - Updated `pyproject.toml` (added `sentence-transformers>=2.7`, `requests>=2.31`), `.gitignore` (ignored `data/kb/*` except `.gitkeep`), and `.env.example` (`EMBEDDING_MODEL`, `CHROMA_COLLECTION`, `KB_STIX_PATH`, `KB_IDS_CACHE_PATH`).
  - Created `src/soc_agent/config.py`: `.env`-backed `Settings` and `get_settings()`.
  - Downloaded MITRE ATT&CK Enterprise STIX bundle (`mitre-attack/attack-stix-data`, 55.3 MB) into `data/kb/enterprise-attack.json` and extracted `tests/fixtures/attack_subset.json` (20 active techniques including `T1110`, `T1046`, `T1068`, `T1071`, plus 1 revoked `T1066` and 1 deprecated `T1153`).
  - Created `src/soc_agent/kb/stix_loader.py`: `TechniqueChunk` model parsing active techniques and sub-techniques (skipping revoked/deprecated), supporting both STIX v18+ `x-mitre-detection-strategy`/`x-mitre-analytic` (`detects`) and legacy `x_mitre_detection`, plus active `course-of-action` mitigations (`mitigates`).
  - Created `src/soc_agent/kb/indexer.py` and `scripts/build_kb.py`: embeds all 706 active techniques with `all-MiniLM-L6-v2` (local-cache-first offline loading) into `chroma_db/` and writes `data/kb/attack_ids.json`.
  - Created `src/soc_agent/kb/retriever.py` (and `src/soc_agent/kb/__init__.py`): sanitized `build_query(alert)` using only `source`, `event_type`, and safe numeric/boolean/port/protocol features (never `raw`, `user`, `host`, `top_usernames`, or CICIDS label fields), `retrieve(alert, k)`, and `attack_ids()` (loads without the embedding model).
  - Updated `README.md` with the one-command `python scripts/build_kb.py` instructions.
- **What was tested:**
  - `pytest -v`: 68 passed (61 prior + 7 new tests in `tests/test_kb.py`), plus `tests/test_kb.py` verified in fixture-fallback mode.
  - Built real index (`python scripts/build_kb.py`): 706 active techniques indexed; verified `T1110` in top 3 for failed-SSH-burst alerts and `T1046` in top 3 for port-scan alerts.
- **Known weaknesses:**
  - `all-MiniLM-L6-v2` has a 256-token context window, so long technique descriptions and detections must be truncated when embedding (`to_document_text`).
  - Query construction relies on hand-crafted feature-to-phrase mappings for auth-log and netflow alerts; new alert sources (e.g., Suricata HTTP/DNS rules) will use the generic fallback query until tailored.
  - Low-volume ramp-up CICIDS2017 `PortScan` windows (e.g., 5 flows on port 80) do not trigger port-scan query cues and fall back to generic flow descriptions.
- **Open questions:**
  - None.

## Phase 4: Baselines (Rules + Scikit-Learn)

- **Status:** Completed
- **What was built:**
  - Updated `pyproject.toml` (added `scikit-learn>=1.5`), `src/soc_agent/schemas.py` (made `TriageReport.mitre_technique` optional `MitreTechnique | None = None` for benign predictions), `src/soc_agent/config.py`, and `.env.example` (`BASELINES_DIR`, `CONFIDENCE_THRESHOLD`).
  - Created `src/soc_agent/baselines/features.py`: explicit allowlist extractor (`extract_alert_features`, `alerts_to_dataframe`) using only numeric/boolean/port/protocol telemetry and excluding all identifiers, raw text, and label-leakage keys (`src_ip`, `dst_ip`, `host`, `user`, `raw`, `id`, `timestamp`, `source_dataset`, `flow_label_counts`, `attack_flow_ratio`, `source_file`, `scenario_tag`, `top_usernames`, `first_seen`, `last_seen`).
  - Created `src/soc_agent/baselines/rules.py`: threshold-based `RulesBaseline`, JSON-serializable `RulesConfig`, and CV tuner `tune_rules_config` outputting `TriageReport` objects.
  - Created `src/soc_agent/baselines/ml.py`: `MLBaseline` comparing `LogisticRegression` (`C in {0.1, 1.0, 10.0}`) and `RandomForestClassifier` (`max_depth in {4, 8, None}`) via 5-fold StratifiedKFold CV on `dev.jsonl`, selecting `LogisticRegression(C=1.0)` (macro-F1 `0.9608`, acc `0.9704` vs RF `0.9521`), and extracting normalized feature importances.
  - Created `src/soc_agent/baselines/train.py` (`python -m soc_agent.baselines.train`) and `src/soc_agent/baselines/scorer.py` (`score_alerts`, `score_all_baselines`, `compute_per_dataset_metrics`), saving `models/baselines/{rules_config.json,ml_baseline.joblib,dev_cv_report.json}` and reporting metrics separately per `source_dataset`.
  - Created `tests/test_baselines.py` and added benign `mitre_technique=None` test in `tests/test_schemas.py`.
- **What was tested:**
  - `pytest -v` passed all 74 unit tests (no network calls, no `test.jsonl` reads), covering anti-leakage invariance, rules verdicts/techniques, LR vs RF CV selection and joblib round-trip, `test.jsonl` training refusal, optional `loghub` auto-pickup, and reusable `score_alerts`.
  - Ran `python -m soc_agent.baselines.train` on `data/labelled/dev.jsonl` (203 records: 162 `cicids2017`, 41 `synthetic`, 0 `loghub`):
    - Rules CV: `cicids2017` acc=`0.9444`, F1=`0.9091`, FNR=`0.1667`, MITRE top-1=`0.9444`; `synthetic` acc=`1.0000`, F1=`1.0000`.
    - ML CV (`LogisticRegression(C=1.0)`): `cicids2017` acc=`0.9630`, F1=`0.9474`, FNR=`0.0000`, MITRE top-1=`0.9630`; `synthetic` acc=`1.0000`, F1=`1.0000`.
- **Known weaknesses:**
  - `data/labelled/dev.jsonl` currently has 0 `loghub` records, so auth-log metrics are evaluated only on `synthetic` (`n=25` auth alerts) until LogHub windows are labelled and splits rebuilt.
  - Rules baseline misses low-volume CICIDS2017 `PortScan` ramp-up windows (`FNR=0.1667` on `cicids2017`) that touch only 1-5 ports, while `LogisticRegression` flags a few benign web/SSH bursts (`tp_precision=0.9000`).
  - `StandardScaler` + `OneHotEncoder` + linear weights can extrapolate unreliably if unseen sensor types (`suricata`, `zeek`) appear without retraining.
- **Open questions:**
  - None (student should label LogHub windows via `scripts/label_helper.py`, rebuild splits, and re-run `python -m soc_agent.baselines.train` before Phase 7 evaluation).

## Phase 5A: Tools and LLM Infrastructure

- **Status:** Completed
- **What was built:**
  - Updated `pyproject.toml` (added `google-genai>=1.0`), `.gitignore` (added `data/llm_cache/`), `.env.example` (added `LLM_BACKEND`, `GEMINI_API_KEY`, `GEMINI_MODEL`, `GEMINI_MODEL_ALT`, `OLLAMA_HOST`, `OLLAMA_MODEL`, `LLM_CACHE_DIR`, `LLM_RPM`, `LLM_MAX_RETRIES`, `ABUSEIPDB_API_KEY`, `IP_BLOCKLIST_PATH`, `EVENTS_DB_PATH`), and `src/soc_agent/config.py` (`Settings` + `get_settings()`).
  - Created `src/soc_agent/agent/llm.py`: `LLMClient` with `complete(system, user, model=None) -> LLMResponse` (`text`, `model`, `backend`, `latency_ms`, `input_tokens`, `output_tokens`, `total_tokens`, `cache_hit`), Gemini/Gemma SDK backend (`google-genai`, embedding system instructions into `contents` when targeting Gemma models), conditional Ollama HTTP `/api/chat` backend (only when `OLLAMA_MODEL` is set), `DiskLLMCache` keyed by SHA-256 of `(model, system, user)`, thread-safe sliding-window `RateLimiter` (`LLM_RPM`), exponential-backoff retries on 429/5xx/timeouts up to `LLM_MAX_RETRIES`, and `FakeLLM` for offline tests.
  - Created `src/soc_agent/tools/` (`related_events.py`, `ip_reputation.py`, `attack_lookup.py`, `__init__.py`) and `data/blocklist.txt`: typed Pydantic tool outputs (`RelatedEventsResult`, `IPReputationResult`, `AttackLookupResult`), SQLite window queries, AbuseIPDB + static CIDR/IP blocklist with disk caching and graceful `"unavailable"` degradation on timeouts/errors, and cached local STIX technique lookup.
  - Created `src/soc_agent/agent/prompts.py` and `src/soc_agent/agent/__init__.py`: system prompt declaring everything in `<DATA>` is untrusted log content, sanitized/truncated `<DATA>` and `<RAW_LOG>` delimiters (stripping control characters and delimiter-escape tags), and strict removal of `flow_label_counts`, `attack_flow_ratio`, `source_file`, `scenario_tag`, and all gold-label fields (`verdict`, `attack_class`, `mitre_technique_id`, `label_source`, `notes`, etc.).
- **What was tested:**
  - `python -m pytest -v` passed all 88 tests (74 prior + 14 new tests in `tests/test_llm.py`, `tests/test_tools.py`, `tests/test_prompts.py`), using mocked Gemini/Ollama/AbuseIPDB transports, fake clock/sleep for RPM and backoff, SQLite lock simulation, prompt-injection tests, and label-leakage checks (including `data/labelled/dev.jsonl`; `data/labelled/test.jsonl` was never read).
- **Known weaknesses:**
  - `LLMClient` live Gemini/Gemma and AbuseIPDB network paths were verified via SDK/HTTP mocks in this phase, not against live external APIs (reserved for Phase 5B/7 smoke runs with `.env` keys).
  - `related_events` depends on an initialized SQLite `alerts` table, which currently starts empty until Phase 6 persists ingested alerts or a caller runs `upsert_alert_events`.
  - Default `data/blocklist.txt` only ships RFC 5737 TEST-NET documentation entries as an offline fallback when `ABUSEIPDB_API_KEY` is unset.
- **Open questions:**
  - None.

## Phase 5B: LangGraph Triage Agent & Batch Runner

- **Status:** Completed
- **What was built:**
  - Updated `pyproject.toml` (added `tqdm>=4.66`), `src/soc_agent/agent/__init__.py`, and `src/soc_agent/agent/llm.py` (added explicit `http_options` timeout + `retry_options(attempts=1)` on `genai.Client` so SDK-internal retries do not multiply with `LLMClient`'s RPM limiter and backoff).
  - Created `src/soc_agent/agent/validators.py`: markdown-fence stripping, JSON + `TriageReport` validation, `attack_ids()` verification (capturing hallucinated technique IDs), `CONFIDENCE_THRESHOLD` (`needs_human=True`) enforcement, and safe `needs_review` fallback builder.
  - Created `src/soc_agent/agent/graph.py`: 5-node LangGraph `StateGraph` (`retrieve_context -> enrich -> reason -> validate -> route`) with single validation-retry loop, `use_rag` / `use_tools` ablation flags, and `run_agent(alert, use_rag=True, use_tools=True, model=None) -> AgentRun`.
  - Created `src/soc_agent/agent/run.py`: resumable CLI (`python -m soc_agent.agent.run --input ... --out ... --model ... --limit N`) with `tqdm` progress, `Alert`/`LabelledAlert` unwrapping, per-alert `flush()` + `os.fsync()`, and clean early-stop on `LLMError` quota failures without writing placeholder rows.
  - Created `tests/test_agent.py` (9 new tests).
- **What was tested:**
  - `python -m pytest -v`: 97 passed (mocked `FakeLLM`, covering valid output, bad JSON, hallucinated technique ID, low confidence, retry->success, retry->fallback, tool timeout, `use_rag`/`use_tools` ablation flags, prompt-injection username inside `<DATA>`, and resumable batch CLI).
  - Real-API smoke test on 6 mixed `data/labelled/dev.jsonl` alerts (1 per `(source_dataset, attack_class)` across `cicids2017` and `synthetic`; `test.jsonl` untouched): configured `.env` primary model (`gemini-3.8-flash`) returned `503 UNAVAILABLE` and `GEMINI_MODEL_ALT` (`gemma-4-31b-it`) hit `504 DEADLINE_EXCEEDED` at 15s, so the smoke run used `--model gemini-3.5-flash-lite`: 6/6 valid JSON on first try (`retries=0`, `fallbacks=0`, `hallucinated=[]`), 5/6 verdict matches (`cicids2017` low-volume ramp-up `port_scan` missed as `false_positive`; SSH brute force mapped to sub-technique `T1110.001`), 1,539–2,026 tokens/alert, and 6/6 cache hits (`cache_hits=6`) on replay.
- **Known weaknesses:**
  - Low-volume CICIDS2017 `PortScan` ramp-up windows still retrieve non-port-scan techniques (`T1567`, `T1090`, `T1599`) and can be misclassified as benign.
  - LLM sometimes predicts an exact sub-technique (`T1110.001` Password Guessing) when gold labels use the parent ID (`T1110`); Phase 7 evaluation should report both exact and parent-normalized MITRE accuracy.
  - `data/labelled/dev.jsonl` still has 0 `loghub` records until `scripts/label_helper.py` is run manually.
- **Open questions:**
  - None.

## Phase 5B Follow-Up: Prompt Audit, Scoped Related Events, Timeout & Prompt Versioning

- **Status:** Completed
- **What was built:**
  - Updated `src/soc_agent/config.py`, `.env.example`, `.env`, and `src/soc_agent/agent/llm.py`: added configurable `LLM_TIMEOUT_S` (default `60.0`, `_float_env` validation) wired into `Settings.llm_timeout_s` and `LLMClient.timeout_seconds`.
  - Updated `src/soc_agent/agent/prompts.py`, `src/soc_agent/agent/__init__.py`, `src/soc_agent/agent/llm.py`, and `src/soc_agent/agent/graph.py`: added `PROMPT_VERSION = "v1.0"`, included it in `DiskLLMCache.make_key(...)` / `get` / `put`, and added `prompt_version` to every `AgentRun`.
  - Updated `src/soc_agent/tools/related_events.py`, `src/soc_agent/agent/graph.py`, and `src/soc_agent/agent/run.py`: added `source_dataset` filtering and strict `ts < ref_utc` enforcement (when `lookahead_minutes <= 0`) in `query_related_events`, wired `source_dataset=alert.source_dataset` in `enrich`, and made `run_batch(..., use_tools=True)` index unwrapped `Alert` metadata/features into `events_db_path` (no gold labels).
  - Expanded `tests/test_prompts.py`, `tests/test_tools.py`, `tests/test_llm.py`, and `tests/test_agent.py` (exhaustive `dev.jsonl` prompt leakage check across all 203 records, dataset-scoped & strictly-earlier `related_events`, `LLM_TIMEOUT_S`, and `PROMPT_VERSION` cache/trace checks).
- **What was tested:**
  - `python -m pytest -v`: 100 passed (no network calls, `test.jsonl` untouched).
  - Rendered and audited full `(system, user)` prompts for a `cicids2017` (`a0dfd6cc90901b8e39879b1a`) and `synthetic` (`3f0a5c59935573f8707edcfa`) dev alert; confirmed `scenario_tag`, `source_file`, `flow_label_counts`, `attack_flow_ratio`, and all label-derived fields are absent.
  - 10-alert `dev.jsonl` smoke test with `gemini-3.5-flash-lite` (5 `cicids2017` + 5 `synthetic`, including 5 benign / 3 synthetic benign look-alikes): 8/10 verdict accuracy, 8/10 parent-normalized technique accuracy (6/10 exact; `T1110` predicted as `T1110.001`), 0 retries, `related_events` returned `"ok"` on 3 alerts with earlier same-dataset same-IP history, latency 1,266–7,390 ms.
- **Known weaknesses:**
  - `synthetic_benign_admin_subnet_scan` (`d92a23cfde`) was flagged as `true_positive` (`T1046`) because internal admin IP `10.10.x.x` scanning multiple ports looks identical to a port scan once `scenario_tag` is stripped.
  - Low-volume `cicids2017` `PortScan` ramp-up window (`98c73a4421`) was still missed as `false_positive`.
  - `data/labelled/dev.jsonl` still has 0 `loghub` records until `scripts/label_helper.py` is run manually.
- **Open questions:**
  - None.

## Step 0 + Phase 6A: Calibration Fix, SQLite Store, FastAPI Backend, Demo Data & Service Layer

- **Status:** Completed
- **What was built:**
  - **Step 0 (`ip_reputation` + confidence rubric):** Updated `src/soc_agent/tools/ip_reputation.py` to return `status="no_signal"` (instead of `"ok"`) for private/internal IPs or when no `ABUSEIPDB_API_KEY` is configured and the IP is absent from the static blocklist; updated `src/soc_agent/agent/graph.py` (`tools_returned_data` + per-call `"returned_data"` flag) so empty/`no_signal`/`unavailable` calls do not count as returned data; added a general `CONFIDENCE RUBRIC` to `src/soc_agent/agent/prompts.py` and bumped `PROMPT_VERSION = "v1.1"`.
  - **SQLite Store (`src/soc_agent/store/db.py`):** Created `SOCStore` and `init_db` managing `alerts`, `triage_runs`, and `feedback` tables with indexes on `timestamp`, `severity`, `verdict`, and `source_dataset`, backward-compatible column migration for Phase 5 `alerts` DBs, shared `related_events` querying (`ON CONFLICT DO UPDATE` in `related_events.py`), and pure-SQL dashboard aggregations (`get_metrics_summary` with SQL window-function `p50`/`p95` latency, confidence histogram bins, needs-human over time, rates, and analyst agreement).
  - **FastAPI App (`src/soc_agent/api/main.py`):** Implemented `create_app` + `uvicorn` entrypoint bound to `API_HOST`/`API_PORT` with `GET /health`, `POST /triage`, `GET /alerts`, `GET /alerts/{id}`, `GET /history`, `POST /feedback`, and `GET /metrics/summary`, enforcing HTTP `413`/`422` oversized-input rejection and exposing `is_demo`.
  - **Demo Seeder & Service Layer:** Created deterministic `src/soc_agent/store/demo_seed.py` + `scripts/seed_demo_data.py` (`data/demo_soc.sqlite3`, 280 alerts, 280 triage runs, 128 feedback rows over 28 days, all `is_demo=True`, refusing to overwrite non-demo DBs and never reading `test.jsonl`), and unified `src/soc_agent/ui/services.py` (`SOCService` with `api` and `demo` modes).
  - **Schemas & Config:** Added shared Phase 6A Pydantic models in `src/soc_agent/schemas.py` and `API_BASE_URL`, `API_MAX_BODY_BYTES`, `DEMO_DB_PATH` in `src/soc_agent/config.py` / `.env.example`.
- **What was tested:**
  - `python -m pytest -q`: 106 passed (zero network calls, `FakeLLM` + `TestClient`, including `test_store_api.py` covering all endpoints, SQL fixture aggregate exactness, filters/pagination, feedback saving, oversized input `413`/`422` rejection, prompt-injection username inside `<DATA>`, demo seeder, and `SOCService` API + Demo modes).
  - Reran the 10-alert `dev.jsonl` smoke test (`gemini-3.5-flash-lite`, `PROMPT_VERSION="v1.1"`): `11ad44a175` triggered `needs_review` (`confidence=0.50`, `needs_human=True`); `a0dfd6cc90` dropped confidence (`0.85 -> 0.75`) and `af572d1180` (`0.95 -> 0.85`) without `ip_reputation` signal; `d92a23cfde` (admin subnet scan) and `98c73a4421` (low-volume ramp-up port scan) remained misclassified at `0.85`.
  - Seeded `data/demo_soc.sqlite3` (`280` alerts, `280` runs, `128` feedback entries) and verified `SOCService(mode="demo").get_metrics_summary()`.
- **Known weaknesses:**
  - Live `POST /triage` still relies on external `ip_reputation` (`no_signal` without `ABUSEIPDB_API_KEY`); in the 10-alert dev smoke test, `needs_human` fired on `11ad44a175` (`0.50`) but not on `d92a23cfde` (`0.85`) or `98c73a4421` (`0.85`).
  - `POST /triage` runs synchronously in the request thread, so slow LLM/timeout calls block the HTTP worker until `LLM_TIMEOUT_S`.
  - `cost_usd` in `triage_runs` uses an indicative static per-model token pricing map (`_MODEL_PRICING_PER_M`) rather than live provider billing APIs.
- **Open questions:**
  - None.
