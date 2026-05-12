# Data Model: PII Guard Re-Hardening

**Branch**: `001-pii-guard-rehardening` | **Date**: 2026-05-12

## Core Types

### RiskLevel

```
RiskLevel = High | Medium | Low | None
```

Composition rule: `max(a, b)` where `High > Medium > Low > None`.

Used as the return type of all classification functions. A composite risk level (e.g., when multiple spans are detected) always reflects the maximum level found.

---

### CRUDClass

```
CRUDClass = Read | Write | Execute | Generate
```

Assigned to a hook event before any PII guard logic runs.

| Value | When assigned | Scan invoked? |
|-------|---------------|---------------|
| Read | File read / document ingestion / clipboard / prompt text | Yes |
| Write | File write, edit, create confirmation | No |
| Execute | Bash / shell command (pre-check + output) | Yes |
| Generate | Normal LLM output / session end | No |

---

### SafeLocationResult

```
SafeLocationResult = {
    is_trusted_root: bool,
    is_sensitive_file: bool,
    should_scan: bool   # = not is_trusted_root OR is_sensitive_file
}
```

`should_scan` is `False` only when the path is under a trusted operational root AND the filename does not match the sensitive-file override list.

---

### FilterResult

```
FilterResult = {
    changed: bool,
    redacted: str | None,
    spans: List[Span]
}

Span = {
    entity_group: str,   # "secret", "account_number", "private_email", etc.
    word: str,
    score: float,        # confidence [0.0, 1.0]
    start: int,
    end: int
}
```

Returned by `pii_guard.client.filter_text()`. `None` when the filter service is unreachable.

---

### HandoffOutcome

```
HandoffOutcome = model_transform | handoff_to_openclaw
```

| Value | Meaning |
|-------|---------|
| `model_transform` | Moderate sensitivity; redacted content routed back to frontier model with transform instruction in `additionalContext` |
| `handoff_to_openclaw` | Must not reach frontier model; no content in response; routed to OpenClaw (full router is a separate effort) |

---

### AgentContract (per-agent response shapes)

**Codex**

Prompt block:
```json
{"decision": "block", "reason": "<message>"}
```

Prompt low-risk (non-blocking):
```json
{
  "hookSpecificOutput": {
    "hookEventName": "UserPromptSubmit",
    "additionalContext": "<message>"
  }
}
```

Pre/post-tool block:
```json
{"continue": false, "stopReason": "<message>"}
```

---

**Claude**

Prompt block:
```json
{"decision": "block", "reason": "<message>"}
```

Prompt low-risk:
```json
{"decision": "block", "reason": "<message with numbered options>"}
```

Pre/post-tool block:
```json
{"continue": false, "stopReason": "<message>"}
```

---

**Copilot**

Prompt block / intercept:
```json
{"handled": true, "handledBy": "pii-guard", "responseContent": "<message>"}
```

Pre/post-tool block:
```json
{"continue": false, "stopReason": "<message>"}
```

---

### RedactionPlaceholder

Standard token set used in redacted output. Malformed joins (e.g., `[PRIVATE_PHONE]2`) are detected and repaired by `redaction.py`.

```
[PRIVATE_PHONE]
[PRIVATE_EMAIL]
[PRIVATE_ADDRESS]
[PRIVATE_URL]
[PRIVATE_PERSON]
[PRIVATE_DATE]
[SECRET]
[ACCOUNT_NUMBER]
```

---

## Module Responsibility Map

```
pii_guard/
├── client.py
│   └── filter_text(text, timeout) → FilterResult | None
│
├── classifier.py
│   ├── classify(text, filter_result) → RiskLevel          # composes model spans + deterministic
│   ├── classify_crud(hook_event, tool_name) → CRUDClass
│   ├── is_session_resume(text) → bool
│   ├── low_risk_words(filter_result) → list[str]
│   └── (internal regex patterns: SSN, phone, email, address, URL, token/key, cred-URL)
│
├── locations.py
│   ├── TRUSTED_ROOTS: list[str]
│   ├── SENSITIVE_FILE_PATTERNS: list[str]
│   ├── is_trusted_read(path) → bool
│   ├── is_sensitive_file(path) → bool
│   └── safe_location_result(path) → SafeLocationResult
│
├── redaction.py
│   ├── safe_redacted(filter_result, original, max_len) → str | None
│   ├── heuristic_redacted(text) → str
│   └── repair_placeholder(text) → str
│
└── contracts.py
    ├── HandoffOutcome (enum)
    ├── route_handoff(risk_level, content_type) → HandoffOutcome
    ├── build_codex_response(risk_level, ...) → dict
    ├── build_claude_response(risk_level, ...) → dict
    ├── build_copilot_response(risk_level, ...) → dict
    └── build_warn_response(agent) → dict         # filter-unavailable warn (no content)
```

---

## Key Invariants

1. `RiskLevel.High` beats all other levels — no function may return a lower level when High is detected.
2. `CRUDClass.Generate` events never reach the PII guard — classification happens before any scan.
3. `SafeLocationResult.should_scan = False` bypasses the network call entirely — no `filter_text()` invocation.
4. When `filter_text()` returns `None` (filter unavailable) and deterministic patterns find High risk → response must contain no raw content.
5. `AgentContract` builders never include raw sensitive content in the response body when risk is High.
6. `heuristic_redacted()` is always applied when `safe_redacted()` returns `None` and the original content contains model-classified PII spans.

---

## Validation Rules

- `classify()` must run deterministic patterns first, then merge model spans. Deterministic results always win for SSN (overrides `private_person` misclassification).
- `is_trusted_read()` must use exact prefix matching, not substring matching (prevents `/home/jack/.codex_backup/` from matching `/home/jack/.codex/`).
- `safe_redacted()` must reject redacted strings that equal the original (no change = not redacted).
- All agent response builders must accept `None` for optional fields and return valid agent-specific JSON.

---

## State Transitions (hook execution flow)

```
hook event received
  → classify_crud(event, tool_name) → CRUDClass
  → if Generate: pass through (no scan)
  → if Write: pass through (no scan)
  → if Read or Execute:
      extract path/command from payload
      → safe_location_result(path) → SafeLocationResult
      → if not should_scan: pass through
      → if should_scan:
          run deterministic patterns (synchronous)
          → if High (deterministic): block immediately (no network call needed)
          → else: filter_text(content) → FilterResult | None
          → if None (unavailable):
              if deterministic High patterns found: block (no content)
              else: warn (no content)
          → else: classify(content, filter_result) → RiskLevel
          → build_<agent>_response(risk_level, ...) → dict
          → emit response
```
