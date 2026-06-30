# Installation

This project supports two independent private-backend modes:

1. **DIRECT** — route eligible handoffs to an Ollama-compatible `/api/chat` endpoint
2. **OPENCLAW** — route eligible handoffs to a local OpenClaw agent

You can run with either backend alone, or with both enabled.

## Supported platforms

- Linux ✅
- macOS ✅
- WSL on Windows ✅
- Windows native ❌ (not yet supported; planned in future release)

## Prerequisites

- Linux, macOS, or WSL with `python3`
- a shell environment that can execute the hook wrappers
- one of the following:
  - an Ollama-compatible endpoint for DIRECT routing
  - OpenClaw installed locally for OPENCLAW routing

## 1. Run the installer

From the repo root:

```bash
bash install.sh
```

By default this installs:

- the Python environment
- the `pf` CLI link
- backend config examples for DIRECT and OPENCLAW
- Claude Code, Codex, and Copilot CLI host configs when those target files do not already exist

Optional flags:

```bash
bash install.sh --hooks-only
bash install.sh --service
bash install.sh --host claude --backend direct
bash install.sh --host codex --backend openclaw
bash install.sh --host copilot --backend direct
bash install.sh --host all --backend both --force-host-config
```

`--hooks-only` skips torch and the NLP filter service, installing only the hook pipeline
and `pii-guard`. Tier 1 detection (deterministic regex + detect-secrets) is fully
functional in this mode. Tier 2 (NLP entity recognition) requires the filter service and
is unavailable until you re-run without `--hooks-only`.

`--host` accepts `claude`, `codex`, `copilot`, `all`, or `none`.

Behavior notes:

- if a host config file does **not** already exist, the installer writes it directly
- if a host config file **does** exist, the installer writes a rendered candidate under `~/.config/privacy-filter/generated/`
- use `--force-host-config` to back up and replace an existing host config file

Optional user service install:

```bash
bash install.sh --service
```

That script creates `.venv/`, installs dependencies, links `pf` into `~/.local/bin/`, stages backend configs, and installs or renders host integration files.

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

After cloning, create the host hook directory symlink(s) you plan to use. For example, point `~/.claude/hooks`, `~/.codex/hooks`, or `~/.copilot/hooks` at the matching repo directory (such as `<repo>/.claude/hooks`). `install.sh` renders host config files with absolute repo paths, but it does **not** create these symlinks for you.

### Claude Code

Files:

- executable wrappers: `hooks/claude/`
- config template: `install/claude/settings.json`

The installer renders the template with your absolute repo path. If `~/.claude/settings.json` does not already exist, it installs it directly. Otherwise it writes a rendered candidate to `~/.config/privacy-filter/generated/claude-settings.json`.

### Codex

Files:

- executable wrappers: `hooks/codex/`
- config template: `install/codex/hooks.json`

The installer renders the template with your absolute repo path. If `~/.codex/hooks.json` does not already exist, it installs it directly. Otherwise it writes a rendered candidate to `~/.config/privacy-filter/generated/codex-hooks.json`.

### Copilot CLI

Files:

- executable wrappers: `hooks/copilot/`
- config template: `install/copilot/settings.json`

The installer renders the template with your absolute repo path. If `~/.copilot/settings.json` does not already exist, it installs it directly. Otherwise it writes a rendered candidate to `~/.config/privacy-filter/generated/copilot-settings.json`.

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
| Copilot CLI host config | `install/copilot/settings.json` |
| DIRECT config example | `install/config/direct_inference.example.json` |
| OPENCLAW/custom agent config example | `install/config/agent.example.json` |
| Hook executables | `hooks/claude/`, `hooks/codex/`, `hooks/copilot/` |

## Compatibility note

The public project name is **privacy-router**, but the current runtime config path remains:

```text
~/.config/privacy-filter/
```

That keeps existing installs working while the public-facing docs and structure use the broader project name.
