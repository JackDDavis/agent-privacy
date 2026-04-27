# privacy-filter

Layered privacy routing for AI-assisted workflows.

This repo provides a local privacy boundary that can sit between a main coding agent and a trusted local-private path. It detects sensitive content locally, decides whether to allow, redact, hand off, or block, and shapes the returned result so downstream agents only receive the minimum safe context they need.

## Current status

The current implementation is working for the core WSL/Codex flow:

- prompt filtering and low-risk auto-redaction
- high-risk choice flow with `allow`, `redact`, and `handoff`
- bare retry commands like `allow` after a block, without forcing the user to paste the sensitive prompt again
- PostToolUse and PreToolUse privacy enforcement
- OpenClaw handoff from WSL using the local `~/.npm-global/bin/openclaw` install
- FastAPI-based local filter service at `127.0.0.1:8005`

## Architecture

The system is split into five practical layers.

### 1. Local filter service (`main.py`)

This is the FastAPI service that wraps the local classification model.

Responsibilities:

- run the `openai/privacy-filter` model locally
- detect candidate sensitive spans
- produce typed redactions like `[PRIVATE_EMAIL]`
- preserve safe structure such as local paths and ordinary URLs
- expose `/health` and `/filter`

Important current behavior:

- `private_date` spans are ignored so date-only content does not get treated as sensitive
- URL query secrets are still redacted
- local file paths are preserved

### 2. Policy layer (`hook_policy.py`)

This layer converts model output into workflow decisions.

Responsibilities:

- classify prompt and Bash/tool-output events
- distinguish low-risk redaction from high-risk handoff
- detect degraded-mode behavior separately from privacy-policy outcomes
- route handoff requests to the local private agent
- shape OpenClaw results into a safe return payload

Important current behavior:

- clean content -> allow
- low-risk prompt content -> redact
- high-risk prompt content -> stop with explicit user choice
- explicit `[handoff] ...` always routes to the local private path
- OpenClaw handoff in WSL prefers `~/.npm-global/bin/openclaw`
- OpenClaw CLI is called with `--json` and `--timeout 120`

### 3. Hook adapter (`hook_runner.py`)

This is the host-facing entry point used by Claude/Codex style hooks.

Responsibilities:

- translate hook payloads into policy calls
- emit hook-compatible responses
- preserve the three user-facing outcomes: allow, redact, handoff
- keep retry UX coherent after blocked prompts

Important current behavior:

- low-risk prompt redaction is returned as hook context
- high-risk prompts show a choice block
- after that choice block, a bare `allow`, `redact`, or `handoff` reuses the saved blocked prompt for a short window
- `[allow] some text` forwards `some text` without the literal prefix token
- successful handoff returns a `[LOCAL AGENT RESULT]` payload

### 4. Hook scripts (`hooks/`, `install.sh`)

This repo contains portable hook scripts for host environments.

Responsibilities:

- connect Codex/Claude hook events to `hook_runner.py`
- keep host-specific wiring thin
- keep policy in Python instead of shell glue

### 5. Local-private agent path (OpenClaw)

OpenClaw is the current local handoff backend.

Responsibilities:

- receive full sensitive content locally
- perform private reasoning in the trusted environment
- return only the minimum safe summary/actionable result

The current WSL handoff path uses the local 2026.4.24 OpenClaw install rather than the stale Windows npm path that was previously being resolved from `PATH`.

## Request flow

### Prompt flow

1. Hook script calls `handle_prompt()`.
2. The prompt is scanned locally.
3. Policy decides one of:
   - allow
   - redact
   - handoff
   - block
4. If the prompt is high-risk with no explicit prefix, the hook stops and offers:
   - `allow`
   - `redact`
   - `handoff`
5. A follow-up bare choice reuses the saved blocked prompt.
6. If handoff runs successfully, the public path receives a `[LOCAL AGENT RESULT]` summary instead of raw sensitive text.

### Tool-output flow

1. Hook script calls `handle_tool_output()`.
2. Output is scanned locally.
3. Policy decides whether to allow, redact, or hand off.
4. Metadata-like commands are skipped to avoid noisy false positives.

### Pre-bash flow

1. Hook script calls `handle_pre_bash()`.
2. Pattern-based checks run before the command executes.
3. Structurally risky commands can be blocked before tool execution.

## Repository layout

- `main.py` - local filter service
- `hook_policy.py` - policy, handoff routing, return shaping
- `hook_runner.py` - hook entry point and host-facing behavior
- `hook_models.py` - shared models
- `hooks/` - portable hook scripts
- `install.sh` - install/wiring helper
- `Docs/PRD.md` - current product/architecture doc
- `Docs/privacy-handoff-router-prd-2026-04-27.md` - future router direction and status

## Running locally

### Start the filter service

```bash
cd /home/jack/privacy-filter
.venv/bin/uvicorn main:app --host 127.0.0.1 --port 8005
```

### Run tests

```bash
cd /home/jack/privacy-filter
.venv/bin/python -m pytest tests/ -q
```

## Known boundaries

- The current handoff backend is OpenClaw only.
- The direct-inference router described in the handoff router PRD is not active yet.
- If a future direct-inference backend is added, it should remain an internal handoff implementation detail rather than a new user-facing choice.

## Related docs

- `Docs/PRD.md`
- `Docs/privacy-handoff-router-prd-2026-04-27.md`
- `Docs/archive/privacy-hook-implementation-spec.md`