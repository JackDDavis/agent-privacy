# Implementation Plan: PII Guard Shared Library & Thin-Adapter Re-Architecture

**Branch**: `001-pii-guard-rehardening` | **Date**: 2026-05-12 | **Spec**: [spec.md](./spec.md)
**Input**: Feature specification from `/specs/001-pii-guard-rehardening/spec.md`

## Summary

Consolidate all shared PII guard logic into a proper Python package at `/home/jack/agent-tools/pii-guard/pii_guard/`, and reduce the three agent hook directories (`.codex/hooks/`, `.copilot/hooks/`, `.claude/hooks/`) to thin adapter scripts. The package provides risk classification (`High | Medium | Low | None`), deterministic pattern detection, CRUD-event gating, safe-location exemptions, redaction, handoff routing, and agent-specific response builders — all tested by a shared suite under `/home/jack/.venvs/shared-tools`.

## Technical Context

**Language/Version**: Python 3.11 (shared venv at `/home/jack/.venvs/shared-tools`)
**Primary Dependencies**: `requests`, `pytest` (already installed in shared venv; no new deps required)
**Storage**: N/A — stateless; no persistent data store
**Testing**: `pytest` via `/home/jack/.venvs/shared-tools/bin/pytest`
**Target Platform**: Linux (WSL Ubuntu), executed by Codex/Claude/Copilot agent runtimes
**Project Type**: Python library + thin adapter scripts (no CLI, no web service)
**Performance Goals**: Clean prompt hook < 200ms end-to-end (excluding remote filter latency); deterministic patterns evaluated before any network call
**Constraints**: Scan bytes capped for large tool output; no OpenClaw/inference calls in this pass; shim in `.copilot/hooks/_filter_client.py` kept until adapters migrated then deleted
**Scale/Scope**: 3 agent environments; ~10 hook adapters total; ~30 shared tests

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

No project constitution file exists (`.specify/memory/constitution.md` contains only the blank template). No formal gates apply. Principles adopted by convention for this feature:

| Principle | Status |
|-----------|--------|
| Single source of truth for shared logic (no PII code in agent dirs) | PASS — architecture mandated by spec |
| No new external dependencies | PASS — uses existing `requests` + `pytest` |
| All paths use the shared venv | PASS — no per-agent venv changes |
| Thin adapters only in agent hook dirs | PASS — enforced by FR-002 and SC-006 |
| Tests cover all risk levels and edge cases | PASS — test plan in spec |

**Post-design re-check**: No violations introduced by Phase 1 design (see data-model.md).

## Project Structure

### Documentation (this feature)

```text
specs/001-pii-guard-rehardening/
├── plan.md              # This file
├── research.md          # Phase 0 output
├── data-model.md        # Phase 1 output
├── quickstart.md        # Phase 1 output
└── tasks.md             # Phase 2 output (/speckit-tasks)
```

### Source Code

```text
/home/jack/agent-tools/pii-guard/
├── pii_guard/
│   ├── __init__.py
│   ├── client.py        # Remote filter client (http://192.168.136.228:8005)
│   ├── classifier.py    # Risk level composition + deterministic patterns + CRUD gating + safe-location logic
│   ├── locations.py     # Trusted operational roots; sensitive file type detection
│   ├── redaction.py     # Safe redaction helpers; malformed placeholder repair
│   └── contracts.py     # Agent-specific response builders (Codex, Claude, Copilot) + handoff routing
├── tests/
│   ├── test_classifier.py          # Unit: risk precedence, patterns, CRUD gating, safe locations
│   ├── test_contracts.py           # Unit: response builder output per agent
│   ├── test_installed_codex_hooks.py
│   ├── test_installed_copilot_hooks.py
│   └── test_installed_claude_hooks.py
└── PLAN.md

/home/jack/.codex/hooks/            # Thin adapters only
/home/jack/.copilot/hooks/          # Thin adapters only; _filter_client.py shim kept until migration complete
/home/jack/.claude/hooks/           # Thin adapters only
```

**Structure Decision**: Single shared package with co-located tests. Agent hook directories remain as adapter locations — no structural changes to those directories beyond updating hook scripts and keeping the Copilot shim.

## Complexity Tracking

No constitution violations requiring justification.
