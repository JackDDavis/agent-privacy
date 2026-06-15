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

    Handoff --> Router[privacy_router/handoff_router.py]
    Router --> Direct[DIRECT backend]
    Router --> OpenClaw[OPENCLAW backend]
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
    B -->|handoff prefix| H[Force handoff routing]
    B -->|redact prefix| I[Force redact or upgrade to handoff]
    B -->|allow prefix| J[Forward original prompt without prefix]
    G --> K[Store blocked prompt briefly]
    K --> L[Bare allow/redact/handoff reuses stored prompt]
    H --> M[privacy_router/handoff_router.py selects backend]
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

The prompt is routed to the private backend selector even if it would otherwise classify as clean.

On success, the downstream agent receives a `[LOCAL AGENT RESULT]` payload.

## Route-selection flow

```mermaid
flowchart TD
    A[Handoff request] --> B{Source / policy / risk}
    B -->|bounded_source_inspection| C[DIRECT]
    B -->|prompt_sensitive_content| C
    B -->|prompt_redact_upgraded_to_handoff| C
    B -->|high_risk_entities + file_content| C
    B -->|bash_command| D[OPENCLAW]
    B -->|secret_search + high| D
    B -->|unknown combination| D
```

The current route selection is intentionally conservative:

- DIRECT is local/private and may receive high-risk content for bounded summarization, minimal extraction, and shaped return payloads
- OPENCLAW is used for command-oriented, agentic/tool-heavy, and unknown cases
- backend failures propagate as handoff failures rather than silently falling back

## Tool-output flow

```mermaid
flowchart TD
    A[Tool output received] --> B[Normalize output]
    B --> C{Metadata-like command?}
    C -->|Yes| D[Skip noisy scan path]
    C -->|No| E[Scan output locally]
    E --> F{Policy result}
    F -->|Allow| G[Continue]
    F -->|Redact| H[Replace or block with redacted output]
    F -->|Handoff| I[Route through privacy_router/handoff_router.py]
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
- high-risk or secret-oriented cases can route to a private backend
- Claude Code receives redacted output through `updatedToolOutput`
- Copilot CLI receives redacted output through `modifiedResult.textResultForLlm`
- Codex blocks with redacted feedback because replacement is not treated as a reliable live control
- `additionalContext` is advisory only and must not be treated as replacement

## Pre-bash flow

```mermaid
flowchart TD
    A[Command received] --> B[Structural risk check]
    B --> C{Risky pattern?}
    C -->|No| D[Allow command]
    C -->|Yes| E[Create bash_command handoff]
    E --> F[privacy_router/handoff_router.py selects OPENCLAW]
```

1. A structural check runs before command execution.
2. The decision is based on command shape rather than full output scanning.
3. Structurally risky commands can be blocked or routed before execution.

This protects against risky command patterns even before the normal output-routing layer would run.

The structural check models more than obvious `cat .env` style reads. It also treats sensitive reads as model-visible when the command copies content to stdout/stderr aliases such as `/dev/stdout`, `/dev/fd/1`, `/proc/<pid>/fd/1`, `/proc/<pid>/fd/2`, or process-substitution destinations such as `>(cat)`.

## Handoff flow

```mermaid
sequenceDiagram
    participant Host as Host hook
    participant Runner as privacy_router/hook_runner.py
    participant Policy as privacy_router/hook_policy.py
    participant Router as privacy_router/handoff_router.py
    participant Direct as DIRECT backend
    participant OC as OpenClaw

    Host->>Runner: Event with sensitive content
    Runner->>Policy: Request handoff
    Policy-->>Runner: Handoff decision
    Runner->>Router: Route request
    alt DIRECT
        Router->>Direct: /api/chat request
        Direct-->>Router: Structured summary
    else OPENCLAW
        Router->>OC: Structured handoff message
        OC-->>Router: Private result
    end
    Router-->>Runner: Raw backend text
    Runner-->>Host: [LOCAL AGENT RESULT]
```

1. Policy decides that full raw content must stay on the trusted private path.
2. `privacy_router/handoff_router.py` selects `DIRECT` or `OPENCLAW`.
3. The selected backend processes the raw content.
4. The result is reshaped into a minimal safe result.
5. `privacy_router/hook_runner.py` formats that result as `[LOCAL AGENT RESULT]` for the downstream agent.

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

Internally, the implementation also uses `block`, `DIRECT`, and `OPENCLAW`, but those stay internal implementation details rather than additional user-facing choices.
