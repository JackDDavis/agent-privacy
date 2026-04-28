# privacy-filter

Layered privacy routing for AI-assisted workflows.

This project provides a local privacy boundary that can sit between a main agent workflow and a trusted local-private path. It detects sensitive content locally, decides whether to allow, redact, hand off, or block, and shapes the returned result so downstream agents only receive the minimum safe context they need.

## Current status

The current implementation supports the main hook-driven workflow:

- prompt filtering and low-risk auto-redaction
- high-risk choice flow with `allow`, `redact`, and `handoff`
- bare retry commands like `allow` after a block, without forcing the user to paste the sensitive prompt again
- PostToolUse and PreToolUse privacy enforcement
- OpenClaw handoff on the trusted local-private path
- a FastAPI-based local filter service at `127.0.0.1:8005`

## What to read

- `Docs/ARCHITECTURE.md` - system structure, responsibilities, and extension points
- `Docs/FLOWS.md` - prompt, tool-output, pre-bash, degraded-mode, and retry flows
- `Docs/archive/privacy-hook-implementation-spec.md` - original archived implementation spec

## Repository layout

- `main.py` - local filter service
- `hook_policy.py` - policy, handoff routing, and return shaping
- `hook_runner.py` - hook entry point and host-facing behavior
- `hook_models.py` - shared models
- `hooks/` - portable hook scripts
- `install.sh` - install and wiring helper
- `Docs/ARCHITECTURE.md` - implementation architecture
- `Docs/FLOWS.md` - request and decision flows

## Running locally

### Start the filter service

```bash
cd <repo-root>
.venv/bin/uvicorn main:app --host 127.0.0.1 --port 8005
```

### Run tests

```bash
cd <repo-root>
.venv/bin/python -m pytest tests/ -q
```

## Current boundaries

- The current handoff backend is OpenClaw.
- The project keeps the user-facing decision model at `allow`, `redact`, and `handoff`.
- If a future direct-inference backend is added, it should remain an internal handoff implementation detail rather than a new user-facing choice.