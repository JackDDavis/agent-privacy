# Copilot Instructions for `agent-privacy`

## Build, test, and lint commands

Use the repo venv unless a command explicitly targets installed hooks.

```bash
# Install/update local environment and host configs
bash install.sh

# Run filter service locally
.venv/bin/uvicorn privacy_router.main:app --host 127.0.0.1 --port 8005

# Root regression suite (privacy_router + hook runner)
.venv/bin/python -m pytest tests/ -q

# Run a single root test
.venv/bin/python -m pytest tests/test_hook_runner.py::TestHandlePrompt::test_clean_prompt_allowed -q

# Shared pii_guard library suite
.venv/bin/python -m pytest agent-tools/pii-guard/tests/ -v

# Run a single pii_guard test
.venv/bin/python -m pytest agent-tools/pii-guard/tests/test_classifier.py::TestDeterministicPatterns::test_ssn_detected -q

# Marker-based runs in pii_guard
.venv/bin/python -m pytest agent-tools/pii-guard/tests/ -m unit -v
.venv/bin/python -m pytest agent-tools/pii-guard/tests/ -m integration -v

# Copilot installed-hook tests in this repo
.venv/bin/python -m pytest .copilot/hooks/tests/ -q
```

There is no dedicated repo-wide lint command configured (no `ruff`/`mypy` task is wired as a standard project command).

## High-level architecture

This repository currently has two related runtime surfaces:

1. `privacy_router/` (service + policy pipeline)
   - `main.py` hosts `/filter` and `/health` using the local model.
   - `hook_runner.py` is the host-facing pipeline entry point (`prompt`, `pre_bash`, `tool_output`).
   - `hook_policy.py` performs policy decisions (`allow`, `redact`, `handoff`, `block`) and auditing.
   - `handoff_router.py` selects `DIRECT` (Ollama-compatible `/api/chat`) vs `OPENCLAW`.
2. `agent-tools/pii-guard/pii_guard/` (shared detector/contract package)
   - Central shared logic for classification, secrets scanning, injection checks, redaction, contracts, and audit logging.
   - Installed host adapters in `.copilot/hooks/`, `.codex/hooks/`, and `.claude/hooks/` are expected to stay thin and delegate here.

Repo-level hook wrappers under `hooks/` are adapter glue to connect host hook events to the Python entry points.

## Key conventions for this codebase

- **Threat model is exfiltration-scoped** (see `.specify/memory/constitution.md`): scan tool output that surfaces the user's own local/private content (`shell_exec`, `file_read`, `mcp__*`, unknown tools) before it reaches a cloud model. Public inbound content (`web_fetch`, `web_search`) is out of scope for exfiltration — at most an injection concern — and is not required-to-scan.
- **Keep coverage harness-generic**: do not depend on any specific MCP server/account (e.g. a particular email server); use `mcp__example__*` in fixtures. Unknown tools (incl. any `mcp__*`) default to scan (Read) so new MCP tools are covered by default.
- Put reusable privacy logic in `agent-tools/pii-guard/pii_guard/` (or another shared module), not in host-specific adapters.
- Keep adapters thin: parse hook payload, call shared helpers, emit host-specific response shape.
- In shared code, do not hardcode workstation-specific paths (`$HOME`, Windows user profiles, distro-specific paths). Use `Path.home()`, env vars, or module-relative resolution.
- Keep fail behavior consistent with current implementation:
  - deterministic high-risk/secrets handling blocks or redacts;
  - injection detection is source-gated and degrades open with audit `degraded` metadata.
- When changing install/config integration, update all linked surfaces together: `README.md`, `docs/installation.md`, `install/` templates, and related tests.
- Preserve existing pytest markers and split:
  - root `tests/` for `privacy_router` behavior;
  - `agent-tools/pii-guard/tests/` for shared package behavior (`unit` / `integration` / `e2e` markers in that package).
