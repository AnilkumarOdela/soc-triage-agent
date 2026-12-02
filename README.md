# SOC Alert-Triage Agent

> **Status:** scaffolding — not yet production-ready.

An LLM-powered agent that ingests raw security alerts (Suricata, Zeek, auth
logs, NetFlow) and returns structured triage reports: verdict, severity, MITRE
ATT&CK technique, reasoning, and recommended actions.  
The agent **recommends only** — it never executes actions autonomously.

## Quick start

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -e ".[dev]"
cp .env.example .env          # fill in your keys
python scripts/build_kb.py    # build the local MITRE ATT&CK ChromaDB index
pytest
```

## Knowledge base (MITRE ATT&CK)

Build (or rebuild) the local ChromaDB knowledge base in one command:

```bash
python scripts/build_kb.py
```

If `data/kb/enterprise-attack.json` is missing (or when `--download` is passed), the script downloads the Enterprise ATT&CK STIX bundle from `mitre-attack/attack-stix-data`, keeps only active techniques and sub-techniques (skipping revoked/deprecated), embeds each technique (`id`, `name`, `description`, `detection`, `mitigations`) with `EMBEDDING_MODEL` (default `all-MiniLM-L6-v2`), and stores the index in `CHROMA_PERSIST_DIR` (`./chroma_db`, git-ignored) plus an active-ID cache at `data/kb/attack_ids.json`.

## Project layout

```
src/soc_agent/
├── ingestion/   # alert parsers & normalisation
├── kb/          # knowledge-base retrieval (ChromaDB)
├── tools/       # LangGraph tool nodes
├── agent/       # graph definition & orchestration
├── store/       # persistence helpers
├── api/         # FastAPI routes
└── ui/          # Streamlit dashboard
data/
├── raw/         # (git-ignored) inbound alert files
├── labelled/    # human-labelled triage examples
└── kb/          # knowledge-base source documents
eval/results/    # evaluation run outputs
tests/           # pytest suite
scripts/         # one-off utility scripts
```

## Rules

See [AGENTS.md](AGENTS.md) for the coding conventions enforced in this repo.
