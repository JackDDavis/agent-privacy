# Flows

## Flow overview

```mermaid
flowchart TD
    Event[Hook event] --> Type{Event type}
    Type -->|Prompt| Prompt[Prompt flow]
    Type -->|Tool output| Tool[Tool-output flow]
    Type -->|Pre-bash| Pre[Pre-bash flow]

    Prompt --> Policy[Policy decision]
    Tool --> Policy
    Pre --> Policy

    Policy --> Allow[Allow]
    Policy --> Redact[Redact]
    Policy --> Handoff[Handoff]
    Policy --> Block[Block]
```

## Prompt flow

```mermaid
flowchart TD
    A[Prompt received] --> B[Detect optional prefix]
    B --> C[Scan prompt locally]
    C --> D{Policy result}
    D -->|Allow| E[Continue unchanged]
    D -->|Redact| F[Return redacted prompt context]
    D -->|High-risk without prefix| G[Show choice block]
    B -->|handoff prefix| H[Route to local-private path]
    B -->|redact prefix| I[Force redact or upgrade to handoff]
    B -->|allow prefix| J[Forward original prompt without prefix]
    G --> K[Store blocked prompt briefly]
    K --> L[Bare allow/redact/handoff reuses stored prompt]
```

### Clean prompt

1. The prompt is scanned locally.
2. If it is unchanged by the filter, policy returns `allow`.
3. The prompt continues normally.

### Low-risk prompt

1. The prompt is scanned locally.
2. If the content is sensitive but safely redactable, policy returns `redact`.
3. The hook returns redacted content as prompt context.

### High-risk prompt with no prefix

1. The prompt is scanned locally.
2. If policy marks it as high-risk, the hook stops.
3. The user sees a choice block with:
   - `allow`
   - `redact`
   - `handoff`
4. The blocked prompt is stored briefly so the user does not need to paste it again.

### Retry after a blocked prompt

If the user replies with a bare choice like `allow`, `redact`, or `handoff`, the hook reuses the most recently blocked prompt from a short-lived pending-prompt store.

That means the retry flow becomes:

1. blocked prompt
2. user replies with `allow`, `redact`, or `handoff`
3. the saved blocked prompt is reused
4. the chosen action is applied

### Explicit `[allow] ...`

The literal prefix is stripped and the original content is forwarded unchanged.

### Explicit `[redact] ...`

The prompt is forced through the redaction path.

If policy upgrades the content to high-risk, the request is handed off instead.

### Explicit `[handoff] ...`

The prompt is routed to the local-private path even if it would otherwise classify as clean.

On success, the downstream agent receives a `[LOCAL AGENT RESULT]` payload.

## Tool-output flow

```mermaid
flowchart TD
    A[Tool output received] --> B[Normalize output]
    B --> C{Metadata-like command?}
    C -->|Yes| D[Skip noisy scan path]
    C -->|No| E[Scan output locally]
    E --> F{Policy result}
    F -->|Allow| G[Continue]
    F -->|Redact| H[Return redacted output]
    F -->|Handoff| I[Route to local-private path]
    F -->|Block| J[Stop or degrade based on category]
```

1. PostToolUse output is normalized.
2. Metadata-like commands can be skipped to avoid noisy false positives.
3. Output is scanned locally.
4. Policy decides whether to:
   - allow
   - redact
   - hand off
   - block in degraded situations

Typical behavior:

- verification output usually prefers redaction
- trusted bounded reads are treated differently from untrusted reads
- high-risk or secret-oriented cases can route to the local-private path

## Pre-bash flow

```mermaid
flowchart TD
    A[Command received] --> B[Structural risk check]
    B --> C{Risky pattern?}
    C -->|No| D[Allow command]
    C -->|Yes| E[Block before execution]
```

1. A structural check runs before command execution.
2. The decision is based on command shape rather than full output scanning.
3. Structurally risky commands can be blocked before execution.

This protects against risky command patterns even before the normal output-routing layer would run.

## Handoff flow

```mermaid
sequenceDiagram
    participant Host as Host hook
    participant Runner as hook_runner.py
    participant Policy as hook_policy.py
    participant Local as OpenClaw

    Host->>Runner: Event with sensitive content
    Runner->>Policy: Request handoff
    Policy->>Local: Structured handoff message
    Local-->>Policy: Private result
    Policy-->>Runner: Safe shaped result
    Runner-->>Host: [LOCAL AGENT RESULT]
```

1. Policy decides that full raw content must stay on the trusted local-private path.
2. `hook_policy.py` builds a structured handoff message.
3. The local-private backend processes the raw content.
4. The result is parsed and reshaped into a minimal safe result.
5. `hook_runner.py` formats that result as `[LOCAL AGENT RESULT]` for the downstream agent.

## Degraded-mode flow

Degraded mode is treated as a system-state problem, not as a privacy-policy success.

Prompt behavior:

- if the filter service is unavailable, the prompt path stops with a degraded message

Tool-output behavior:

- degraded behavior depends on the command category
- some low-risk or trusted paths can continue
- higher-risk cases remain blocked

Pre-bash behavior:

- structurally risky commands remain blocked if the service is degraded

## Current user-facing outcomes

The public decision model is intentionally small:

- `allow`
- `redact`
- `handoff`

Internally, the implementation also uses `block` for enforcement or degraded cases, but the interactive choice model remains centered on those three outcomes.