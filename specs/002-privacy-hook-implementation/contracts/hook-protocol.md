# Contract: Claude Hook Interface

Both `pii-filter.sh` (UserPromptSubmit) and `pii-filter-read.sh` (PostToolUse/Read) delegate to `hook_runner.py` for all policy decisions. The bash hooks are thin wrappers.

## Invocation

```bash
python3 /home/jack/privacy-filter/hook_runner.py <event> <payload_json>
```

| Argument | Values | Description |
|----------|--------|-------------|
| `event` | `prompt` \| `tool_output` | Hook event type |
| `payload_json` | JSON string | Full hook payload from Claude |

`hook_runner.py` writes a single JSON object to stdout and exits 0. The hook echoes that output verbatim.

---

## UserPromptSubmit (`event=prompt`)

### Input payload (from Claude)

```json
{ "prompt": "<user prompt text>" }
```

### User-intent detection

Before scanning, `hook_runner.py` checks for a prefix in the prompt:

| Prefix | Meaning |
|--------|---------|
| `[allow] ` | Force allow; strip prefix; pass through unchanged |
| `[redact] ` | Force redact; strip prefix; apply redaction |
| `[handoff] ` | Force handoff; strip prefix; route to local agent |

Prefix detection is case-insensitive. Prefix is stripped before the processed prompt is returned.

### Output: allow through (no PII or `[allow]` prefix)

```json
{}
```

(Empty object — Claude treats no output as pass-through; exit 0 is equivalent)

### Output: auto-redact

Emitted when `action=redact`, no user prefix, content is only low-risk PII.

```json
{
  "hookSpecificOutput": {
    "hookEventName": "UserPromptSubmit",
    "userPromptSubmitResult": "<redacted prompt text>"
  }
}
```

### Output: block for user choice

Emitted when `action=handoff` or `action=redact` with `user_choices` populated and no prefix present.

```json
{
  "continue": false,
  "stopReason": "[PII GUARD] Sensitive content detected.\n\nOptions:\n  [allow]   — send your original prompt unchanged\n  [redact]  — send with PII replaced (recommended)\n  [handoff] — route to local private agent\n\nRe-submit your prompt with one of these prefixes."
}
```

### Output: degraded block

```json
{
  "continue": false,
  "stopReason": "[PRIVACY FILTER DEGRADED] The privacy filter service is unreachable. Restart it with:\n  cd /home/jack/privacy-filter && .venv/bin/uvicorn main:app --host 127.0.0.1 --port 8005"
}
```

### Output: handoff result injection

Emitted after `route_to_local_agent()` returns a `MinimalSafeResult`.

```json
{
  "hookSpecificOutput": {
    "hookEventName": "UserPromptSubmit",
    "userPromptSubmitResult": "[LOCAL AGENT RESULT]\n<summary>\n\n<actionable>\n\n<withheld note if present>"
  }
}
```

---

## PostToolUse/Read (`event=tool_output`)

### Input payload (from Claude)

```json
{
  "tool_name": "Read",
  "tool_response": "<file content string or object>"
}
```

### Output: allow through

```json
{}
```

### Output: annotate with redacted content

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PostToolUse",
    "additionalContext": "PRIVACY FILTER: File contained PII that has been redacted. Redacted version:\n\n<redacted content>"
  }
}
```

### Output: stop and annotate with handoff result

```json
{
  "continue": false,
  "stopReason": "Content was routed to the local private agent.",
  "hookSpecificOutput": {
    "hookEventName": "PostToolUse",
    "additionalContext": "[LOCAL AGENT RESULT]\n<shaped result>"
  }
}
```

### Output: degraded stop

```json
{
  "continue": false,
  "stopReason": "[PRIVACY FILTER DEGRADED] ..."
}
```

---

## Server Start Protocol

Both hooks ensure the filter service is running before scanning. They start uvicorn with:

```bash
nohup .venv/bin/uvicorn main:app --host 127.0.0.1 --port 8005 ...
```

Note: `127.0.0.1` (not `0.0.0.0`) per Constitution Principle I.

If the service fails to start within 30 seconds, the hook emits a degraded block response and exits 0.
---

## PreToolUse/Bash (`event=pre_bash`)

### Input payload (from Claude)

```json
{
  "tool_name": "Bash",
  "tool_input": {
    "command": "<bash command string>"
  }
}
```

### Exempt commands (pass-through, exit 0)

- Verification commands: pytest, unittest, tox, nox, ruff, mypy
- OpenClaw control commands: openclaw agent/doctor/gateway/sessions

### Output: allow through (no risk detected or exempt)

```json
{}
```

### Output: intercept — route to local agent

Emitted when the command matches a secret search or structural risky pattern.

```json
{
  "continue": false,
  "stopReason": "[LOCAL EXEC]\n\n[LOCAL AGENT RESULT]\n<summary>\n\n<actionable>"
}
```

### Output: degraded block (structural match)

Emitted when the filter service is unavailable AND the command structurally matches a risky pattern.

```json
{
  "continue": false,
  "stopReason": "[PRE-BASH DEGRADED] The privacy filter is unavailable. This command has been blocked because it structurally matches a risky pattern."
}
```

### Output: degraded pass-through (no structural match)

When the filter service is unavailable but the command does NOT match any risky pattern:

```json
{}
```

(Empty — pass through, since we can't scan and it doesn't look risky)

### Output: handoff failed

```json
{
  "continue": false,
  "stopReason": "[HANDOFF FAILED] The local agent could not process this content. The original content has been blocked for safety."
}
```
