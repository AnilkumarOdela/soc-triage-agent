# AGENTS.md — SOC Alert-Triage Agent: Coding Rules

These rules apply to every contributor and every AI agent working in this
repository.  They are **non-negotiable**.

---

## 1 · One module per task

Each task / PR must touch **one** top-level module (e.g. `ingestion`, `kb`,
`tools`).  Cross-cutting changes (schemas, config) are the only exception, and
they must be called out explicitly in the PR description.

## 2 · Type hints everywhere

Every function, method, and class attribute **must** carry a full type
annotation.  Use `from __future__ import annotations` at the top of each file.
`Any` is forbidden unless accompanied by a `# noqa: ANN401` comment and a
justification.

## 3 · Pydantic for all schemas

All data structures that cross a module boundary — alerts, triage reports,
tool inputs/outputs, API request/response bodies — **must** be declared as
`pydantic.BaseModel` subclasses with field-level validators.  Plain `dict`
passing between modules is forbidden.

## 4 · Every module ships with pytest tests; you must run them

Before marking any task complete, run:

```bash
pytest tests/
```

All tests must pass.  New code requires new tests in `tests/`.  Coverage of
the happy path **and** at least two invalid-input cases is mandatory per model
or function.

## 5 · Never put secrets in code

API keys, passwords, tokens, and connection strings live **only** in `.env`
(git-ignored).  Use `python-dotenv` + `os.getenv()`.  Any hard-coded secret
found in a review is an automatic rejection.

## 6 · LLM output is always validated against Pydantic schemas

Raw LLM responses must never be passed downstream as strings.  Parse them
immediately into the appropriate Pydantic model.  Use structured output / JSON
mode where the LLM provider supports it; fall back to regex extraction +
validation otherwise.  A `ValidationError` must be caught, logged, and
escalated — never silently swallowed.

## 7 · The agent only recommends actions and never executes them

`recommended_actions` in `TriageReport` is a **read-only suggestion list**.
No tool node, no API handler, and no UI callback may execute, trigger, or
schedule an action without explicit human confirmation outside this codebase.

## 8 · Ask before adding dependencies

Before adding any new package to `pyproject.toml`, open a discussion or PR
comment describing: what the package does, why no existing dependency covers
it, and its licence.  Obtain approval before merging.
