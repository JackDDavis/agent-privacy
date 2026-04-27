# Contract: Policy Decision (FR6)

Every call to `classify_prompt_policy()`, `classify_bash_policy()`, or their filter-failure variants MUST return a `PolicyDecision` with all fields populated.

## Schema

```json
{
  "action": "allow | redact | handoff | block",
  "matched_policy": "<string — identifier for the matched rule>",
  "reason": "<string — human-readable explanation>",
  "risk_level": "none | low | medium | high",
  "recommended_next_action": "<string — what the hook should do next>",
  "user_choices": ["allow", "redact", "handoff"] | null,
  "redacted_output": "<string — redacted text>" | null,
  "handoff_result": {
    "summary": "<string>",
    "actionable": "<string>" | null,
    "withheld": "<string>" | null
  } | null,
  "degraded": false | true
}
```

## Field Rules

| Field | Required | Notes |
|-------|----------|-------|
| `action` | always | One of the four HookAction values |
| `matched_policy` | always | Stable identifier string; used in audit log |
| `reason` | always | Human-readable; shown in stopReason or hook log |
| `risk_level` | always | Set from span entity groups and policy context |
| `recommended_next_action` | always | Imperative string: "Continue with redacted content", "Route to local agent", etc. |
| `user_choices` | when multiple safe paths exist | Subset of ["allow","redact","handoff"] |
| `redacted_output` | when action=redact | The sanitized text |
| `handoff_result` | after handoff completes | Populated by hook_runner, not policy classifier |
| `degraded` | always | True only when decision forced by service failure |

## Invariants

- `degraded=True` → `action=BLOCK`
- `action=BLOCK` does not imply `degraded` (policy-driven blocks have `degraded=False`)
- `user_choices` is null when action is BLOCK (no choice available on hard blocks)
- `handoff_result` is never populated by `classify_*`; it is set by `route_to_local_agent()` after execution

## Example: Redactable prompt

```json
{
  "action": "redact",
  "matched_policy": "prompt_redactable",
  "reason": "Prompt contains an email address that can be safely redacted.",
  "risk_level": "low",
  "recommended_next_action": "Continue with redacted content.",
  "user_choices": ["allow", "redact", "handoff"],
  "redacted_output": "Email [PRIVATE_EMAIL] the report.",
  "handoff_result": null,
  "degraded": false
}
```

## Example: Degraded-mode block

```json
{
  "action": "block",
  "matched_policy": "prompt_filter_unavailable",
  "reason": "Privacy filter service is unreachable.",
  "risk_level": "high",
  "recommended_next_action": "Restart the privacy filter service and retry.",
  "user_choices": null,
  "redacted_output": null,
  "handoff_result": null,
  "degraded": true
}
```

## Example: High-risk handoff required

```json
{
  "action": "handoff",
  "matched_policy": "high_risk_entities",
  "reason": "Detected secret or account number in bash output.",
  "risk_level": "high",
  "recommended_next_action": "Route full content to local-private agent; return minimal result.",
  "user_choices": ["handoff"],
  "redacted_output": null,
  "handoff_result": null,
  "degraded": false
}
```
