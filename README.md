# privacy-router

Layered privacy routing for AI-assisted workflows.

`privacy-router` provides a local privacy boundary between an agent host and trusted private backends. It scans locally, decides whether content should continue unchanged, continue in redacted form, route to a private backend, or stop, then shapes the returned result so downstream agents only receive the minimum safe context they need.

## What this repo includes

- a local FastAPI filter service
- a policy and audit layer for prompt, tool-output, and pre-command events
- a routed handoff layer with two backend paths:
  - **DIRECT** for bounded summarization through an Ollama-compatible `/api/chat` endpoint
  - **OPENCLAW** for higher-risk and command-oriented local-private work
- executable hook wrappers for **Claude Code** and **Codex**
- install-ready host configuration files and config examples

## Start here

- **Install and host setup:** [`docs/installation.md`](docs/installation.md)
- **Project structure and system design:** [`docs/architecture.md`](docs/architecture.md)
- **Behavior and decision flows:** [`docs/flows.md`](docs/flows.md)
- **Contributing:** [`CONTRIBUTING.md`](CONTRIBUTING.md)

## Supported setups

| Host | DIRECT only | OPENCLAW | Install assets |
| --- | --- | --- | --- |
| Claude Code | Yes | Yes | `hooks/claude/`, `install/claude/settings.json` |
| Codex | Yes | Yes | `hooks/codex/`, `install/codex/hooks.json` |

Use **DIRECT only** when you want the fast path without OpenClaw. Use **OPENCLAW** when you want command-oriented or higher-risk handoffs to stay on the local-private agent path.

## Repository layout

| Path | Purpose |
| --- | --- |
| `privacy_router/` | Core implementation package |
| `privacy_router/main.py` | Local filter service |
| `privacy_router/hook_policy.py` | Policy classification, audit logging, OpenClaw routing |
| `privacy_router/handoff_router.py` | Route selection and DIRECT backend dispatch |
| `privacy_router/hook_runner.py` | Host-facing hook entry point |
| `privacy_router/hook_models.py` | Shared models and config types |
| `hooks/` | Executable host hook wrappers |
| `install/` | Install-ready host configs and config examples |
| `docs/` | Public documentation |
| `tests/` | Automated test suite |

## Quick local run

```bash
cd <repo-root>
bash install.sh
```

By default, `install.sh` installs the Python environment, stages backend config files, and installs or renders Claude Code and Codex host configs.

Run tests:

```bash
cd <repo-root>
.venv/bin/python -m pytest tests/ -q
```

## Install assets

- Claude Code settings template: `install/claude/settings.json`
- Codex hooks template: `install/codex/hooks.json`
- DIRECT config example: `install/config/direct_inference.example.json`
- Local-agent config example: `install/config/agent.example.json`

## Compatibility note

The public project name is **privacy-router**.

Some runtime identifiers still use `privacy-filter` for compatibility with the current config and service surface, including:

- `~/.config/privacy-filter/...`
- service names such as `privacy-filter.service`
- log and lock file names

## Current boundaries

- The user-facing decision model stays centered on `allow`, `redact`, and `handoff`.
- DIRECT routing is intended for bounded summarization-style tasks where a minimal structured result is enough.
- OPENCLAW remains the conservative path for risky prompts, command-oriented tasks, and unknown combinations.
