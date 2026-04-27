# Research: Layered Privacy Routing System

**Feature**: 002-privacy-hook-implementation  
**Status**: Complete — all NEEDS CLARIFICATION resolved

---

## Decision 1: Claude Code hook user-choice mechanism

**Question**: How does a UserPromptSubmit hook present Allow / Redact / Handoff choice without a native picker?

**Decision**: Prefix-convention protocol  
The hook checks for a `[allow]`, `[redact]`, or `[handoff]` prefix at the start of the prompt. If the prompt is clean (no PII detected), it passes through. If PII is detected and no prefix is present, the hook blocks with a structured `stopReason` message explaining the three options. The user re-submits with the appropriate prefix. On re-submission the hook strips the prefix before passing the prompt downstream.

For redactable content (no high-risk entities), the hook MAY auto-redact without requiring a choice and instead annotate the submission — this preserves workflow momentum (Constitution Principle III) and satisfies UX2. Auto-redact is only used when `changed=True` and no `HIGH_RISK_ENTITY_GROUPS` spans are present.

**Rationale**: Claude Code's `UserPromptSubmit` hook has three output modes:
1. Exit 0 with no output → allow through unchanged
2. JSON `{hookSpecificOutput: {hookEventName: "UserPromptSubmit", userPromptSubmitResult: "..."}}` → replace prompt
3. JSON `{"continue": false, "stopReason": "..."}` → block, show message to user

There is no native multi-button picker. The prefix convention provides the user-choice model without a separate UI and is portable across host environments (satisfies FR1, UX1).

**Alternatives considered**:
- *Always auto-redact*: Does not satisfy FR2 or UX1 (no explicit choice).
- *Always block until choice*: Too disruptive for redactable content; violates Constitution Principle III.
- *Separate choice prompt injection via additionalContext*: Only available in PostToolUse, not UserPromptSubmit.

---

## Decision 2: Generic local-private agent protocol

**Question**: What interface lets `route_to_local_agent()` work with any trusted local agent, not just OpenClaw?

**Decision**: Command-config with a `--message` argument protocol, backed by a JSON config file.

A `LocalAgentConfig` model specifies:
- `command: list[str]` — the base CLI command to invoke
- `message_flag: str` — the flag used to pass the message (default `--message`)
- `use_json: bool` — whether to pass `--json` (default `True`)
- `timeout: int` — subprocess timeout in seconds (default 150)
- `config_path: Path` — loaded from `~/.config/privacy-filter/agent.json`; falls back to OpenClaw defaults

The `route_to_local_agent()` function builds: `command + [message_flag, message]`, runs it, parses stdout, and calls `shape_return_payload()`.

**Rationale**: The current `route_to_openclaw()` directly assembles OpenClaw CLI args. Making it generic only requires parameterizing the command list. A JSON config file keeps it user-configurable without code changes. This satisfies FR7 without adding a new abstraction layer.

**Alternatives considered**:
- *HTTP endpoint*: More generic but adds a network contract; OpenClaw doesn't expose one by default.
- *stdin JSON protocol*: More formal but requires local agent to support stdin, which OpenClaw does not currently.
- *Environment variable*: Less discoverable than a config file.

---

## Decision 3: Return-path shaping contract

**Question**: What is the minimal safe result format that lets the main workflow continue without leaking sensitive content?

**Decision**: `MinimalSafeResult` with three fields — `summary`, `actionable`, `withheld`.

```python
class MinimalSafeResult(BaseModel):
    summary: str          # what was done/found, no raw PII
    actionable: str | None  # the concrete output needed to continue
    withheld: str | None    # note about omitted content
```

The `shape_return_payload()` function extracts text from whatever the local agent returns (str, list, dict via `_extract_openclaw_text`), then formats it into a `MinimalSafeResult`. It does NOT re-transmit the raw sensitive content.

The hook then injects the shaped result as either `userPromptSubmitResult` (for UserPromptSubmit) or `additionalContext` (for PostToolUse).

**Rationale**: FR6 defines `handoff_result` on the `PolicyDecision`; this is the concrete type for that field. Three fields cover all observed output patterns (summaries, direct answers, withheld-content notes) without over-constraining local agent output format.

**Alternatives considered**:
- *Free-form string*: Loses structure needed for `withheld_note` injection.
- *Rich structured output*: Unnecessary; the main workflow only needs enough context to continue.

---

## Decision 4: Degraded-mode distinction from policy handoff

**Question**: How should `classify_*_filter_failure()` communicate that a decision was forced by service failure, not policy?

**Decision**: Add `degraded: bool = True` field to `PolicyDecision` and return `HookAction.BLOCK` (not `HANDOFF`) on filter failure in the default case.

The hook translates a `BLOCK` + `degraded=True` decision into a `{"continue": false, "stopReason": "[PRIVACY FILTER DEGRADED] ..."}` response, distinct from a policy-driven block.

Existing exceptions in `classify_bash_filter_failure()` (allow for openclaw control, verification, trusted bounded reads) are preserved — these are explicitly categorized as advisory-only patterns and are well-scoped. They must be annotated as such in the code.

**Rationale**: Constitution Principle II requires hooks to return a structured blocking response when the service is unavailable. The current behavior (returning `HANDOFF` on failure) disguises a degraded condition as a successful policy decision, violating FR8. Using `BLOCK + degraded=True` makes the condition unambiguous to both the user and any audit log reader.

---

## Constitution Re-Evaluation (post-research)

All four pre-Phase-0 violations are resolved by the design decisions above:

| Violation | Resolution |
|-----------|-----------|
| `--host 0.0.0.0` in 4 locations | Change to `127.0.0.1` everywhere |
| `pii-filter.sh` fail-open on `pf` error | Hook calls `hook_runner.py`; runner returns BLOCK on any scan failure |
| `classify_prompt_filter_failure` returns HANDOFF | Changed to BLOCK + `degraded=True` |
| `classify_bash_filter_failure` default returns HANDOFF | Changed to BLOCK + `degraded=True` |
