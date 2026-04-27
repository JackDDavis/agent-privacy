# Data Model: Layered Privacy Routing System

**Feature**: 002-privacy-hook-implementation

---

## Enums

### `HookAction` (updated)

```python
class HookAction(str, Enum):
    ALLOW = "allow"      # user-facing choice + internal
    REDACT = "redact"    # user-facing choice + internal
    HANDOFF = "handoff"  # user-facing choice + internal
    BLOCK = "block"      # internal enforcement only; not a user-facing choice
```

`BLOCK` is new. It represents a hard enforcement stop — no fallback, no redacted path. Used for:
- policy-driven rejection of high-risk content that cannot be safely redacted or handed off
- degraded-mode blocks (filter unavailable)

### `RiskLevel` (new)

```python
class RiskLevel(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
```

Populated by the policy layer based on span entity groups and the classification result.

---

## Core Models

### `PolicyDecisionBase` (updated — FR6)

```python
class PolicyDecisionBase(BaseModel):
    action: HookAction
    matched_policy: str
    reason: str
    risk_level: RiskLevel                      # NEW
    recommended_next_action: str               # NEW — human-readable instruction
    user_choices: list[str] | None = None      # NEW — populated when user must choose
    redacted_output: str | None = None         # NEW — populated when action=redact
    handoff_result: MinimalSafeResult | None = None  # NEW — populated after handoff completes
    degraded: bool = False                     # NEW — True when driven by service failure
```

**Key invariant**: `degraded=True` implies `action=BLOCK`. `degraded=False` implies action was a policy decision.

**Key invariant**: `user_choices` is non-null when `action` is ALLOW, REDACT, or HANDOFF and more than one safe path exists. It contains the strings `["allow", "redact", "handoff"]` (subset as appropriate).

### `MinimalSafeResult` (new — return-path shaping)

```python
class MinimalSafeResult(BaseModel):
    summary: str                  # what was processed locally, no raw PII
    actionable: str | None = None # concrete answer for the downstream workflow
    withheld: str | None = None   # note describing what was omitted and why
```

This is the only payload the local-private agent path returns to the main workflow. Raw sensitive content must never appear in this struct.

### `LocalAgentConfig` (new — generic handoff)

```python
class LocalAgentConfig(BaseModel):
    command: list[str]            # base CLI command
    message_flag: str = "--message"
    use_json: bool = True
    timeout: int = 45
```

Loaded from `~/.config/privacy-filter/agent.json`. Falls back to OpenClaw defaults when the file is absent:

```python
OPENCLAW_DEFAULT = LocalAgentConfig(
    command=["openclaw", "agent", "--agent", "main"],
    message_flag="--message",
    use_json=True,
    timeout=45,
)
```

### `HandoffRequest` (new — local agent wire format)

```python
class HandoffRequest(BaseModel):
    source: str       # "prompt" | "bash_output" | "file_content"
    command: str      # originating command or "" for prompts
    content: str      # full sensitive content (stays on local path)
    reason: str       # why this was handed off
```

This is serialized into the `--message` argument (or equivalent) passed to the local agent command.

---

## Existing Models (unchanged)

- `SpanLike` — PII span from classifier
- `RangeModel` — byte range for path allowlisting
- `UrlReplacementModel` — URL sanitization result
- `FilterScanBase` / `FilterScanResponse` — `/filter` response
- `AuditEntryBase` / `AuditEntry` — audit log record
- `PromptHookResponse` — UserPromptSubmit block response
- `PostToolUseResponse` — PostToolUse stop response

---

## Entity Relationships

```
FilterScanResponse
  └── spans: list[SpanLike]
  └── safe_path_ranges: list[RangeModel]
  └── url_replacements: list[UrlReplacementModel]

PolicyDecisionBase
  └── action: HookAction
  └── risk_level: RiskLevel
  └── handoff_result: MinimalSafeResult | None

HandoffRequest ──[passed to]──> LocalAgentConfig.command
                                └── returns raw text
                                └── shape_return_payload() ──> MinimalSafeResult

PolicyDecisionBase.handoff_result ──> MinimalSafeResult ──> hook JSON output
```

---

## State Transitions

```
scan_text() → FilterScanResult
               │
               ▼
classify_*_policy(scan) → PolicyDecision
  ├── action=ALLOW  → hook: pass through
  ├── action=REDACT → hook: replace with scan.redacted
  ├── action=HANDOFF → hook: call route_to_local_agent()
  │                          └── shape_return_payload() → MinimalSafeResult
  │                          └── hook: inject shaped result
  └── action=BLOCK  → hook: {"continue": false, "stopReason": ...}

classify_*_filter_failure() → PolicyDecision (degraded=True, action=BLOCK)
  └── hook: {"continue": false, "stopReason": "[DEGRADED] ..."}
```
