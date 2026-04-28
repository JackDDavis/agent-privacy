# privacy-router

Layered privacy routing for AI-assisted workflows.

`privacy-router` provides a local privacy boundary that can sit between a main agent workflow and trusted local-private backends. It detects sensitive content locally, decides whether to allow, redact, hand off, or block, and shapes returned results so downstream agents only receive the minimum safe context they need.

## Current status

The current implementation supports the main hook-driven workflow:

- prompt filtering and low-risk auto-redaction
- high-risk choice flow with `allow`, `redact`, and `handoff`
- bare retry commands like `allow` after a block, without forcing the user to paste the sensitive prompt again
- PostToolUse and PreToolUse privacy enforcement
- a routed handoff layer with two backends:
  - **DIRECT** for lower-latency bounded summarization through an Ollama-compatible `/api/chat` endpoint
  - **OPENCLAW** for higher-risk and command-oriented local-private work
- a FastAPI-based local filter service at `127.0.0.1:8005`

## Routing model

```mermaid
flowchart TD
    Event[Hook event] --> Scan[Local scan and policy]
    Scan --> Decision{Decision}
    Decision -->|Allow| Allow[Continue unchanged]
    Decision -->|Redact| Redact[Return redacted context]
    Decision -->|Handoff| Route[handoff_router.py]
    Decision -->|Block| Block[Stop]

    Route --> RouteChoice{Route choice}
    RouteChoice -->|DIRECT| Direct[Ollama-compatible /api/chat]
    RouteChoice -->|OPENCLAW| OpenClaw[OpenClaw local agent]
```

## What to read

- `Docs/ARCHITECTURE.md` - system structure, routing layers, and extension points
- `Docs/FLOWS.md` - prompt, tool-output, pre-bash, degraded-mode, and handoff flows

## Repository layout

- `main.py` - local filter service
- `hook_policy.py` - policy classification, local-agent invocation, audit logging
- `handoff_router.py` - backend route selection and direct-inference dispatch
- `hook_runner.py` - hook entry point and host-facing behavior
- `hook_models.py` - shared models and config types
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

## Direct inference configuration

The DIRECT handoff path reads:

```text
~/.config/privacy-filter/direct_inference.json
```

Minimum example:

```json
{
  "base_url": "http://<ollama-host>:11434"
}
```

Optional fields:

- `model`
- `think`
- `temperature`
- `timeout`

## Compatibility note

The public project name is **privacy-router**.

For now, some runtime identifiers still use `privacy-filter` for compatibility with the existing install and config surface, including:

- `~/.config/privacy-filter/...`
- system service names
- log and lock file names

## Current boundaries

- The user-facing decision model stays centered on `allow`, `redact`, and `handoff`.
- DIRECT routing is intended for bounded summarization-style tasks where a minimal structured result is enough.
- OPENCLAW remains the conservative path for risky prompts, command-oriented tasks, and unknown combinations.
