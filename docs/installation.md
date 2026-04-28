# Installation

This project supports two independent private-backend modes:

1. **DIRECT** — route eligible handoffs to an Ollama-compatible `/api/chat` endpoint
2. **OPENCLAW** — route eligible handoffs to a local OpenClaw agent

You can run with either backend alone, or with both enabled.

## Prerequisites

- Linux or WSL with `python3`
- a shell environment that can execute the hook wrappers
- one of the following:
  - an Ollama-compatible endpoint for DIRECT routing
  - OpenClaw installed locally for OPENCLAW routing

## 1. Install the local service

From the repo root:

```bash
bash install.sh
```

Optional user service install:

```bash
bash install.sh --service
```

That script creates `.venv/`, installs dependencies, and links `pf` into `~/.local/bin/`.

## 2. Choose your backend pairing

### DIRECT only

Copy the example config:

```bash
mkdir -p ~/.config/privacy-filter
cp install/config/direct_inference.example.json ~/.config/privacy-filter/direct_inference.json
```

Then edit `base_url` to your Ollama-compatible host.

### OPENCLAW only

No extra config is required if your OpenClaw install matches the default command path.

If you need a custom local-agent command, start from:

```bash
mkdir -p ~/.config/privacy-filter
cp install/config/agent.example.json ~/.config/privacy-filter/agent.json
```

Then edit the command fields.

### DIRECT + OPENCLAW

Provide both config files. The router will choose the backend based on source, policy, and risk.

## 3. Install host integration

### Claude Code

Files:

- executable wrappers: `hooks/claude/`
- config template: `install/claude/settings.json`

Use the template as the basis for your Claude Code hook configuration, then replace `<repo>` with your absolute repo path.

### Codex

Files:

- executable wrappers: `hooks/codex/`
- config template: `install/codex/hooks.json`

Use the template as the basis for your Codex hook configuration, then replace `<repo>` with your absolute repo path.

## 4. Start the filter service

```bash
.venv/bin/uvicorn privacy_router.main:app --host 127.0.0.1 --port 8005
```

## 5. Validate the install

Run the automated suite:

```bash
.venv/bin/python -m pytest tests/ -q
```

Then verify your chosen host integration with a simple prompt and, if configured, a handoff case.

## Install map

| Need | File |
| --- | --- |
| Claude Code host config | `install/claude/settings.json` |
| Codex host config | `install/codex/hooks.json` |
| DIRECT config example | `install/config/direct_inference.example.json` |
| OPENCLAW/custom agent config example | `install/config/agent.example.json` |
| Hook executables | `hooks/claude/`, `hooks/codex/` |

## Compatibility note

The public project name is **privacy-router**, but the current runtime config path remains:

```text
~/.config/privacy-filter/
```

That keeps existing installs working while the public-facing docs and structure use the broader project name.
