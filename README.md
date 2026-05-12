# privacy-filter

PII guard hooks for AI agent runtimes (Codex, Claude Code, Copilot CLI).

Intercepts prompts, command strings, and tool output to detect and block or redact sensitive content before it reaches the frontier model or gets logged.

---

## How it works

A remote filter service (`http://192.168.136.228:8005/filter`) provides NLP-based PII detection. The hooks add deterministic regex patterns on top as a fallback — so obvious PII (SSNs, private keys, credential URLs) is caught even when the model service is unavailable.

**Risk levels** — `High > Medium > Low`:

| Level | Examples | Default action |
|-------|----------|---------------|
| High | Secrets, private keys, SSNs, account numbers, credential-bearing URLs | Block |
| Medium | Email, phone, street address | Redact or offer choices |
| Low | Names, dates | Present numbered options |

**Hook coverage per agent**:

| Event | Codex | Claude Code | Copilot CLI |
|-------|-------|-------------|-------------|
| Prompt (pre-turn) | ✅ | ✅ | ✅ |
| Pre-tool (command) | ✅ | ✅ | ✅ |
| Post-tool (output) | ✅ | ✅ (Bash/Read/Edit/Write) | ✅ |

---

## Architecture

The `pii_guard` Python package (`agent-tools/pii-guard/pii_guard/`) is the single source of truth. Agent-specific hook scripts are thin adapters.

```
agent-tools/pii-guard/
├── pii_guard/
│   ├── client.py       — remote filter client
│   ├── classifier.py   — risk classification, CRUD gating, deterministic patterns
│   ├── locations.py    — trusted operational path exemptions
│   ├── redaction.py    — fallback redaction, placeholder repair
│   └── contracts.py    — per-agent response builders, handoff routing
└── tests/
    ├── test_classifier.py
    ├── test_contracts.py
    ├── test_installed_claude_hooks.py
    ├── test_installed_codex_hooks.py
    └── test_installed_copilot_hooks.py

~/.codex/hooks/         — thin Codex adapters
~/.copilot/hooks/       — thin Copilot adapters
~/.claude/hooks/        — thin Claude Code adapters
```

**CRUD-aware gating**: the guard only scans ingress surfaces (prompt text, command strings, file reads, command output). Normal generation output is never scanned.

**Safe locations**: reads of trusted operational paths (hook scripts, skill files, agent config) are exempt from routine scanning. Secret files (`.env`, `*.pem`, `*.key`, etc.) under those paths are still scanned.

**Fail-closed**: when the filter service is unavailable, deterministic patterns run locally. High-risk content is blocked with no raw content in the response. Low-risk content emits a warning with no content exposed.

---

## Running tests

```bash
# Unit tests (no network required)
/home/jack/.venvs/shared-tools/bin/pytest agent-tools/pii-guard/tests/ -m unit -v

# Existing Copilot hook tests
/home/jack/.venvs/shared-tools/bin/pytest ~/.copilot/hooks/tests/ -v

# Integration tests (requires live filter service)
/home/jack/.venvs/shared-tools/bin/pytest agent-tools/pii-guard/tests/ -m integration -v
```

---

## Current status

**Branch `001-pii-guard-rehardening`** — re-hardening in progress.

Spec, implementation plan, and 46-task breakdown are complete. See:

- [`specs/001-pii-guard-rehardening/spec.md`](specs/001-pii-guard-rehardening/spec.md)
- [`specs/001-pii-guard-rehardening/plan.md`](specs/001-pii-guard-rehardening/plan.md)
- [`specs/001-pii-guard-rehardening/tasks.md`](specs/001-pii-guard-rehardening/tasks.md)

Goal: move all shared logic into `pii_guard/`, reduce hook dirs to thin adapters, add CRUD gating, safe-location exemptions, and fail-closed behavior.

The previous shared logic lived in `.copilot/hooks/_filter_client.py` and was imported by all three agent runtimes via `sys.path`. That coupling is what this work removes.
