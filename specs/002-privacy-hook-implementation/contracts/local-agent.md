# Contract: Local-Private Agent Interface

## Overview

`route_to_local_agent()` in `hook_policy.py` routes sensitive content to a trusted local-private agent and returns a `MinimalSafeResult`. The agent implementation is configurable.

## Configuration

File: `~/.config/privacy-filter/agent.json`

```json
{
  "command": ["openclaw", "agent", "--agent", "main"],
  "message_flag": "--message",
  "use_json": true,
  "timeout": 150
}
```

If the file does not exist, the OpenClaw defaults above are used.

## Invocation

`route_to_local_agent()` builds the subprocess command as:

```
command + (["--json"] if use_json) + [message_flag, message_string]
```

Where `message_string` is the serialized `HandoffRequest` formatted for human/agent readability (see below).

## HandoffRequest format (--message content)

```
A2A Request:
Task: Process sensitive <source> locally and return only what is needed to continue the current coding task.
Needed context: <reason>
Sensitive fields: Full raw <source> content follows.
Allowed return: concise answer, minimal evidence, and any withheld-details note that matters.
Output shape: short summary, actionable details, withheld note if applicable.

Command: <command or "(none)">
Raw <source> content:
<content>
```

## Response contract

The local agent MUST write to stdout. The `route_to_local_agent()` function accepts:

| stdout format | Handling |
|--------------|----------|
| JSON object with `reply`, `message`, `output`, `content`, `text`, `response`, or `result` key | Extract that field's value |
| JSON object with `payloads` key | Recurse into payloads |
| JSON array | Concatenate text of each element |
| Plain text | Use directly |

The extracted text is passed to `shape_return_payload()` which returns a `MinimalSafeResult`.

## shape_return_payload() behavior

Extracts three parts from the agent's response text using heuristic parsing:
1. **Summary** — first paragraph or first N sentences
2. **Actionable** — lines after a "answer:", "result:", or "actionable:" label; or the full text if no label
3. **Withheld** — lines after a "withheld:", "omitted:", or "note:" label

If parsing fails to identify distinct sections, the full response text becomes `summary` and `actionable` and `withheld` are null.

## Failure handling

If the agent command fails (non-zero exit, timeout, subprocess error):
- `route_to_local_agent()` raises `RuntimeError` with the error message
- The hook catches this and emits a `BLOCK` response with `stopReason` explaining the handoff failed
- This is distinct from a degraded filter condition; it is logged as `handoff_agent_failure`

## Requirements for alternative agents

A local-private agent is compatible with this interface if:
1. It accepts a `--message <string>` argument (or configurable equivalent)
2. It returns the result on stdout (JSON or plain text)
3. It exits 0 on success, non-zero on failure
4. It runs exclusively on the local machine (no outbound network calls with sensitive content)
