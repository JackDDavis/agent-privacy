# Implementation Plan: Layered Privacy Routing System

**Branch**: `002-privacy-hook-implementation` | **Date**: 2026-04-26 | **Spec**: [PRD](../../Docs/PRD.md)  
**Input**: Feature specification from `Docs/PRD.md`

## Summary

Restore the explicit `Allow / Redact / Handoff` decision model across the full layered privacy-routing system. Three critical drifts exist in the current implementation: (1) `classify_prompt_policy()` auto-routes any PII to `handoff` instead of offering a choice or preferring `redact` for low-risk content; (2) the Claude hook scripts (`pii-filter.sh`, `pii-filter-read.sh`) bypass the policy engine entirely and use the `pf` CLI directly; (3) service-degraded conditions are mislabeled as policy-driven handoff. This feature resets the architecture to the PRD model: classification → structured policy decision (FR6 contract) → hook/interceptor with explicit user choice, plus a generalized local-private path with return-path shaping and honest degraded-mode reporting.

## Technical Context

**Language/Version**: Python 3.12.3 (WSL2 Ubuntu)  
**Primary Dependencies**: FastAPI, uvicorn[standard], torch, transformers, pydantic, requests  
**Storage**: N/A — stateless service; audit log at `/tmp/privacy-hook-decisions.jsonl`  
**Testing**: pytest (`tests/` directory)  
**Target Platform**: Linux local (WSL2 Ubuntu), binds to `127.0.0.1:8005`  
**Project Type**: local web-service + CLI tool + hook integrations  
**Performance Goals**: interactive-use latency; <30s filter call timeout  
**Constraints**: `127.0.0.1:8005` only, Python 3.11+, stateless, fail-closed  
**Scale/Scope**: single developer, local-only deployment

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

### Pre-Phase 0 Assessment

| Principle | Finding | Status |
|-----------|---------|--------|
| I. Local-First | `ensure_server()`, `pii-filter.sh`, `pii-filter-read.sh`, `install.sh` all use `--host 0.0.0.0` | **VIOLATION** |
| I. Local-First | `pii-filter.sh` allows prompt through if `pf` fails (`\|\| { exit 0; }`) — fail-open | **VIOLATION** |
| II. Fail-Closed | `classify_prompt_filter_failure()` returns `HANDOFF` on filter unavailability; must return `BLOCK` | **VIOLATION** |
| II. Fail-Closed | `classify_bash_filter_failure()` default case returns `HANDOFF`; same issue | **VIOLATION** |
| III. Minimal Disruption | Path allowlisting and URL sanitization implemented | PASS |
| IV. Typed Redaction | Placeholder map matches constitution | PASS |
| V. Unit-Tested | Tests exist; new logic must include tests before shipping | PASS (ongoing) |

**Pre-Phase 0 gate**: ERROR on 4 violations. All 4 are correctible by this feature — no unjustified complexity required.

### Post-Phase 1 Re-Check

All violations resolved by design decisions in `research.md`:
- `127.0.0.1` everywhere
- `hook_runner.py` never fails open
- `classify_*_filter_failure()` returns `BLOCK + degraded=True`
- All new logic requires test coverage before task is marked done

**Post-Phase 1 gate**: PASS

## Project Structure

### Documentation (this feature)

```text
specs/002-privacy-hook-implementation/
├── plan.md              ← this file
├── research.md          ← Phase 0 output (resolved)
├── data-model.md        ← Phase 1 output
├── quickstart.md        ← Phase 1 output
├── contracts/
│   ├── policy-decision.md   ← FR6 structured decision contract
│   ├── hook-protocol.md     ← Claude hook stdin/stdout contract
│   └── local-agent.md       ← Generic local-private agent contract
└── tasks.md             ← Phase 2 output (/speckit-tasks — not created here)
```

### Source Code (repository root)

```text
hook_models.py      # Pydantic models — add HookAction.BLOCK, RiskLevel, FR6 fields,
                    #   LocalAgentConfig, MinimalSafeResult, HandoffRequest
hook_policy.py      # Policy engine — fix host binding, fix filter-failure returns,
                    #   fix classify_prompt_policy, add route_to_local_agent,
                    #   add shape_return_payload, add load_local_agent_config
hook_runner.py      # NEW — Python entry point for bash hooks; takes event + payload,
                    #   runs full policy pipeline, returns Claude JSON
~/.claude/hooks/
├── pii-filter.sh       # Update — delegate to hook_runner.py; fix host binding
└── pii-filter-read.sh  # Update — delegate to hook_runner.py; fix host binding
install.sh          # Update — fix --host 0.0.0.0 → 127.0.0.1
tests/
├── test_hook_policy.py  # Update — add tests for BLOCK, degraded, new classify* behavior
├── test_hook_models.py  # Update — add tests for new model fields/enums
└── test_hook_runner.py  # NEW — integration tests for hook_runner.py pipeline
```

**Structure Decision**: Single flat project (unchanged from 001). New `hook_runner.py` is a single-file entry point that wires the policy engine to the Claude hook JSON contracts. No src/ subdirectory needed.

## Implementation Notes

### 1. `hook_models.py` changes

Add to `HookAction`:
```python
BLOCK = "block"
```

Add `RiskLevel` enum (none/low/medium/high).

Extend `PolicyDecisionBase` with FR6 fields: `risk_level`, `recommended_next_action`, `user_choices`, `redacted_output`, `handoff_result`, `degraded`.

Add `MinimalSafeResult`, `LocalAgentConfig`, `HandoffRequest` models (see `data-model.md`).

`PolicyDecisionResponse` and `PolicyDecision` alias inherit new fields automatically.

### 2. `hook_policy.py` changes

**Constitution fixes** (non-negotiable):
- `ensure_server()`: `"--host", "0.0.0.0"` → `"--host", "127.0.0.1"`
- `classify_prompt_filter_failure()`: return `BLOCK + degraded=True` (not HANDOFF)
- `classify_bash_filter_failure()` default case: return `BLOCK + degraded=True`

**Policy logic fixes**:
- `classify_prompt_policy()`: split into two behaviors:
  - `changed=True`, no high-risk entities → `REDACT`, `user_choices=["allow","redact","handoff"]`
  - `changed=True`, high-risk entities present → `HANDOFF`, `user_choices=["handoff"]`
  - `changed=False` → `ALLOW` (unchanged)
- All `classify_*` returns must populate all FR6 fields

**Generalization**:
- Rename `route_to_openclaw()` → `route_to_local_agent(config: LocalAgentConfig, ...)`
- Add `load_local_agent_config()` → reads `~/.config/privacy-filter/agent.json`, falls back to `OPENCLAW_DEFAULT`
- Add `shape_return_payload(raw_text: str) -> MinimalSafeResult`
- Preserve `_extract_openclaw_text()` for backward compat; `shape_return_payload()` uses it internally

### 3. `hook_runner.py` (new file)

Entry point: `python3 hook_runner.py <event> <payload_json>`

Events:
- `prompt` — handles UserPromptSubmit pipeline
- `tool_output` — handles PostToolUse pipeline

Pipeline for `prompt`:
1. Parse `payload["prompt"]`
2. Check for `[allow]/[redact]/[handoff]` prefix → if found, strip and force that action
3. Call `ensure_server()` → if fails, return degraded block JSON
4. Call `scan_text(prompt)` → if fails, call `classify_prompt_filter_failure()` → return block JSON
5. Check `should_skip_prompt_scan(prompt)` → if true, return allow JSON
6. Call `classify_prompt_policy(prompt, scan)` → get decision
7. Route based on decision:
   - `ALLOW` → return `{}`
   - `REDACT` with no user prefix and `user_choices` populated → return block with choice message
   - `REDACT` with `[redact]` prefix or auto-redact → return `userPromptSubmitResult`
   - `HANDOFF` → call `route_to_local_agent()`, shape result, return `userPromptSubmitResult`
   - `BLOCK` → return `{"continue": false, "stopReason": reason}`
8. Write audit entry via `audit_decision()`

Pipeline for `tool_output` mirrors prompt pipeline but uses `classify_bash_policy()` and returns PostToolUse contract.

### 4. Hook script updates

`pii-filter.sh` becomes:
```bash
#!/usr/bin/env bash
set -euo pipefail
payload=$(cat)
python3 /home/jack/privacy-filter/hook_runner.py prompt "$payload"
```

`pii-filter-read.sh` becomes equivalent for `tool_output` event.

Both scripts no longer contain server-start logic (moved to `hook_runner.py`), `pf` calls, or JSON construction.

### 5. `install.sh`

Change `--host 0.0.0.0` to `--host 127.0.0.1` in the systemd service `ExecStart` and in the "Next steps" echo.

### 6. Test coverage (required before tasks close)

New/updated tests must cover:
- `HookAction.BLOCK` and `RiskLevel` enum values
- `classify_prompt_policy()`: low-risk → REDACT, high-risk → HANDOFF, clean → ALLOW
- `classify_prompt_filter_failure()`: returns BLOCK, `degraded=True`
- `classify_bash_filter_failure()` default: returns BLOCK, `degraded=True`
- `classify_bash_filter_failure()` exceptions (openclaw control, verification) still return ALLOW
- `route_to_local_agent()`: success path (mock subprocess), failure path (raises RuntimeError)
- `shape_return_payload()`: parses structured and unstructured agent responses
- `hook_runner.py` prompt pipeline: allow, auto-redact, choice-block, handoff, degraded
- `hook_runner.py` tool_output pipeline: allow, annotate, degraded

## Complexity Tracking

> No unjustified constitution violations. All violations above are correctible within this feature.

## Out of Scope

- Changes to `main.py` or the `/filter` HTTP API (covered by 001)
- New entity types or placeholder map changes (constitution amendment required)
- Codex hook integration (parallel effort; not in this branch)
- New tests for model accuracy (constitution explicitly excludes this)
