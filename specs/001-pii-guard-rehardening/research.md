# Research: PII Guard Re-Hardening

**Branch**: `001-pii-guard-rehardening` | **Date**: 2026-05-12

## Current State Audit

### What exists today

`/home/jack/.copilot/hooks/_filter_client.py` is the de-facto shared library:
- Remote filter client (`http://192.168.136.228:8005/filter`)
- Risk group constants (`_HIGH_RISK_GROUPS`, `_REDACTABLE_PII_GROUPS`, `_LOW_RISK_GROUPS`)
- Deterministic regex patterns (SSN, phone, email, URL, address)
- `filter_text()`, `has_high_risk_spans()`, `has_redactable_pii()`, `has_low_risk_pii()`
- `has_real_secrets()` (excludes 40-char git SHAs)
- `safe_redacted()`, `heuristic_redacted()`, `_has_corrupted_placeholder()`
- `build_medium_stop_reason()`, `build_low_risk_stop_reason()`
- `is_allowed()` / `strip_allow_prefix()` (Copilot-specific `1:` override)

All three agent hook sets (`~/.codex/hooks/`, `~/.copilot/hooks/`, `~/.claude/hooks/`) insert
`/home/jack/.copilot/hooks` into `sys.path` and import from `_filter_client`. This is the
cross-agent coupling that must be eliminated.

### Existing hook inventory

| Agent | Hook file | Event | Scanning scope |
|-------|-----------|-------|----------------|
| Copilot | `pii_prompt_hook.py` | userPromptSubmitted | Prompt text |
| Copilot | `pii_pre_bash_hook.py` | preToolUse (Bash) | Command string |
| Copilot | `pii_post_bash_hook.py` | postToolUse | Tool output |
| Copilot | `pii_agent_stop_hook.py` | agentStop | (unknown) |
| Codex | `pii_prompt_hook.py` | UserPromptSubmit | Prompt text |
| Codex | `pii_pre_bash_hook.py` | PreToolUse | Command string |
| Codex | `pii_post_bash_hook.py` | PostToolUse | Tool output |
| Claude | `pii_prompt_hook.py` | UserPromptSubmit | Prompt text |
| Claude | `pii_pre_bash_hook.py` | PreToolUse (Bash) | Command string |
| Claude | `pii_post_bash_hook.py` | PostToolUse | Tool output (Bash/Read/Edit/Write) |

Existing tests live in `/home/jack/.copilot/hooks/tests/` (pytest). Tests for Codex and Claude
installed hooks do not yet exist.

---

## Decision: Module Decomposition

**Decision**: Split `_filter_client.py` content into five purpose-scoped modules in `pii_guard/`.

**Rationale**: One 300-line file mixing network I/O, pattern matching, risk logic, redaction, and response building is hard to test in isolation. Splitting enables independent unit tests for each concern and makes safe-location + CRUD classification addable without entangling existing logic.

**Alternatives considered**:
- Keep as single file but move to shared location — rejected; doesn't address the testability problem or make safe-location/CRUD classification clean to add.
- Agent-specific packages — rejected; defeats the goal of a single source of truth.

**Module assignments**:

| Module | Owns |
|--------|------|
| `client.py` | `FILTER_URL`, `TIMEOUT_FAST`, `TIMEOUT_OUTPUT`, `MAX_SCAN_BYTES`, `filter_text()` |
| `classifier.py` | Risk group constants, all regex patterns, `classify()` → `RiskLevel`, `has_high_risk_spans()`, `has_redactable_pii()`, `has_low_risk_pii()`, `has_real_secrets()`, `has_ssn()`, `low_risk_words()`, CRUD event classification, session resume detection |
| `locations.py` | Trusted root list, sensitive filename patterns, `is_trusted_read()`, `is_sensitive_file()` |
| `redaction.py` | `safe_redacted()`, `heuristic_redacted()`, `_has_corrupted_placeholder()`, placeholder repair |
| `contracts.py` | Per-agent response builders, `HandoffOutcome` enum, `model_transform` vs `handoff_to_openclaw` routing |

---

## Decision: Shim Migration Strategy

**Decision**: Leave `_filter_client.py` in `.copilot/hooks/` as a thin re-export shim until all three agent adapter sets have been updated to import from `pii_guard` directly. Then delete the shim.

**Rationale**: Allows incremental migration without breaking the Copilot hooks (which have an existing test suite) while the shared package is built.

**Shim content (minimal)**:
```python
# Temporary re-export shim — delete after all adapters migrated to pii_guard
from pii_guard.client import *
from pii_guard.classifier import *
from pii_guard.redaction import *
from pii_guard.contracts import *
```

**Alternatives considered**: Delete immediately and update all adapters at once — higher risk of breaking the existing Copilot test suite mid-migration.

---

## Decision: CRUD Event Classification

**Decision**: Classify each hook event into `Read | Write | Execute | Generate` before deciding whether to invoke the PII guard. Generation events are never scanned.

**Rationale**: Scanning generation output (normal LLM text) produces false positives (e.g., the agent explaining how to format a phone number) and adds latency with no risk reduction.

**Classification rules**:

| Hook event | Tool / context | CRUD class | Scan? |
|------------|---------------|------------|-------|
| UserPromptSubmit / userPromptSubmitted | — | Read (user input ingress) | Yes |
| PreToolUse (Bash / bash) | command string | Execute (pre-check) | Yes — high-risk only |
| PostToolUse: Bash / bash | command output | Execute (output) | Yes |
| PostToolUse: Read / view | file content | Read | Yes |
| PostToolUse: Edit / Write | confirmation | Write (no content returned) | No |
| PostToolUse: Create | confirmation | Write | No |
| agentStop / session end | metadata | Generate | No |
| Normal generation (text output) | — | Generate | No |

**Claude-specific**: `PostToolUse` fires for `Bash`, `Read`, `Edit`, `Write`. The payload's `tool_name` field selects the classification. Current Claude `pii_post_bash_hook.py` does not gate on tool type — it scans all PostToolUse events. The refactored version will gate correctly.

**Alternatives considered**: Scan all PostToolUse events — current approach; leads to unnecessary scanning of Edit/Write confirmations.

---

## Decision: Safe Location Matching

**Decision**: Before invoking the PII guard for any read-type operation, check whether the path falls under a trusted operational root AND is not a known sensitive file type. If both conditions are met, pass through without a network call.

**Trusted operational roots** (read-only inspection exempt):
```
/home/jack/.codex/
/home/jack/.copilot/
/home/jack/.claude/
/home/jack/.openclaw/
/home/jack/.agents/
/home/jack/agent-tools/
/home/jack/docs/
/home/jack/.venvs/
```

**Sensitive file override** (always scan, even under trusted root):
- Filenames: `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `credentials`, `secret`, `token`, `*.token`
- Directory names: `.ssh/`, `.gnupg/`, `secrets/`, `credentials/`
- Content-bearing paths that contain known secret patterns in the command itself

**Algorithm**:
1. Extract file path from tool payload (or infer from command).
2. If no path extractable → scan normally.
3. If path starts with a trusted root → check sensitive file override.
4. If sensitive file → scan normally (full guard).
5. If trusted root and not sensitive file → pass through without network call.
6. If outside trusted roots → scan normally.

**Rationale**: Prevents hook interruption during agent self-inspection (reading config, skills, hook scripts) while maintaining full guard on secret files under trusted paths.

**Alternatives considered**: No safe-location exemption — current behavior; breaks config/skill inspection. Full allowlist of individual files — unmaintainable.

---

## Decision: URL and Token Policy

**Decision**: Plain URLs are `None` (not PII). Escalate to `High` only when URL contains credential-bearing query parameters or authority-embedded credentials. Token-like values use context-dependent options.

**Credential-bearing URL detection** (regex patterns):
- Query parameter names: `token`, `api_key`, `apikey`, `key`, `secret`, `signature`, `sig`, `password`, `auth`, `access_token`, `refresh_token`, `code`
- Authority credentials: `https://user:password@host`
- Signed storage URL patterns (AWS S3 `X-Amz-Signature`, GCS `X-Goog-Signature`)

**Token/key context matrix**:

| Context | Options shown |
|---------|--------------|
| Known live-secret pattern (private key, AWS key) | block or handoff_to_openclaw |
| Token-like value in user prompt | redact or handoff |
| Token-like value in command output | redact (default), or handoff |
| Token-like value in command being executed (args, env vars) | block if would expose to logs |
| Test fixture in trusted hook/test directory | allow, redact, or handoff |

**Rationale**: The `_URL_RE` in `_filter_client.py` currently escalates all URLs — this produces false positives for plain links that the agent legitimately needs to access. The PLAN.md policy is precise about when escalation applies.

---

## Decision: Fail-Closed Behavior on Filter Unavailability

**Decision**: When the remote filter is unavailable, use deterministic patterns to determine risk. If deterministic patterns find High-risk content → block with no content. If no High-risk patterns and content is low-risk → warn with no content. Replace current fail-open behavior that passes content through.

**Rationale**: Current post-tool hooks prepend `"[PII GUARD: filter unavailable — output not scanned]\n\n"` and return the full raw content. This exposes potentially sensitive content in the agent context. The PLAN.md mandates fail-closed.

**Implementation**:
```
filter_unavailable:
  run deterministic patterns on content
  if high_risk_patterns_found:
    → block, no content in response
  else:
    → warn, no content in response (agent sees only the warning)
```

**Alternatives considered**: Current fail-open with warning — acceptable for low-risk scenarios but violates the requirement for high-risk content.

---

## Decision: Session Resume Bypass

**Decision**: Detect session resume commands by regex before running any PII scanning. Pass them through unconditionally.

**Patterns** (case-insensitive):
- `resume session <id>`
- `codex resume <id>`

**Rationale**: These are operational commands, not user data. The `<id>` portion is a session identifier, not PII. Blocking them breaks normal agent workflow.

**Implementation**: Add `is_session_resume(text: str) -> bool` to `classifier.py`.

---

## Decision: Handoff Routing Split

**Decision**: `contracts.py` exposes a `HandoffOutcome` enum (`model_transform | handoff_to_openclaw`) and a `route_handoff(risk_level, content_type) -> HandoffOutcome` function. Selection logic:

| Condition | Outcome |
|-----------|---------|
| Raw credentials / private keys / bulk PII | `handoff_to_openclaw` |
| Moderate sensitivity; redaction yields safe result | `model_transform` |
| Content requires local context/tools | `handoff_to_openclaw` |

`model_transform` returns `additionalContext` with the transform instruction; frontier model processes the redacted result. `handoff_to_openclaw` returns no content to the frontier.

**Rationale**: Current code routes everything to OpenClaw by default (not yet implemented). The split prevents unnecessary OpenClaw latency for content that just needs a simple transformation.

**Scope note**: Full handoff router dispatch is a separate effort. This feature only defines the split enum and routing helper in `contracts.py`.

---

## Resolved Unknowns

All technical unknowns resolved from PLAN.md and code inspection. No NEEDS CLARIFICATION items remain.

- Remote filter URL: `http://192.168.136.228:8005/filter` — confirmed in `_filter_client.py`
- Shared venv: `/home/jack/.venvs/shared-tools` — confirmed in PLAN.md
- Agent hook payload formats: confirmed from existing hook code
- `_filter_client.py` content inventory: confirmed from source read
- Existing test suite location: `/home/jack/.copilot/hooks/tests/`
- Missing tests: Codex and Claude installed-hook tests do not yet exist
