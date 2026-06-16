# Architecture

## Purpose

`privacy-router` is a layered privacy-routing system for AI-assisted workflows.

Its job is to sit between a main agent workflow and trusted local-private execution paths, then decide whether content should:

- continue unchanged
- continue in redacted form
- be handed off to a private backend
- be blocked

The implementation is intentionally split into small layers rather than one large hook script.

## System overview

```mermaid
flowchart LR
    Host[Host hook environment] --> Runner[privacy_router/hook_runner.py\nHook adapter]
    Runner --> Policy[privacy_router/hook_policy.py\nPolicy and routing]
    Policy --> Filter[privacy_router/main.py\nLocal filter service]
    Policy --> Router[privacy_router/handoff_router.py\nBackend router]
    Router -->|DIRECT| Direct[Ollama-compatible\n/api/chat backend]
    Router -->|OPENCLAW| OpenClaw[OpenClaw\nlocal-private backend]
    Filter --> Policy
    Direct --> Router
    OpenClaw --> Router
    Router --> Policy
    Policy --> Runner
    Runner --> Host
```

## Layer 1: Local filter service

**File:** `privacy_router/main.py`

This service wraps the local classification model and exposes the runtime filter API.

Responsibilities:

- run the local privacy model
- expose `/health` and `/filter`
- preserve useful structure where policy depends on it
- emit typed redactions such as `[PRIVATE_EMAIL]`

Important behavior:

- local file paths are preserved
- ordinary URLs are preserved unless sensitive query or auth material must be masked
- date-only content is treated as non-sensitive

## Layer 2: Policy and audit

**File:** `privacy_router/hook_policy.py`

This layer converts scan results into workflow decisions and owns the common handoff plumbing.

Responsibilities:

- classify prompt and tool-output events
- distinguish low-risk redaction from high-risk handoff
- separate degraded-mode behavior from privacy-policy behavior
- build structured handoff messages
- invoke OpenClaw for OPENCLAW-routed requests
- write audit records, including route metadata

Important behavior:

- clean content -> allow
- low-risk content -> redact
- high-risk prompt content -> explicit choice before handoff
- OpenClaw is invoked with structured output and an explicit timeout budget
- OpenClaw execution is serialized with a lock so overlapping local-agent calls do not collide

## Layer 3: Backend routing

**File:** `privacy_router/handoff_router.py`

This layer decides which private backend should execute a handoff.

Responsibilities:

- classify handoff requests into `DIRECT` or `OPENCLAW`
- load direct-inference configuration
- call an Ollama-compatible `/api/chat` backend for DIRECT requests
- propagate backend failures without silently falling back

Important behavior:

- bounded file inspection can use DIRECT
- prompt-sensitive handoffs can use DIRECT even when the input is high risk, because DIRECT is local/private
- high-risk file content can use DIRECT when only a minimal shaped summary is needed
- bash-command handoffs always use OPENCLAW
- unknown combinations default to OPENCLAW

## Layer 4: Hook adapter

**File:** `privacy_router/hook_runner.py`

This is the host-facing adapter used by supported hook environments.

Responsibilities:

- translate hook payloads into policy calls
- emit hook-compatible responses
- preserve the small user-facing decision model
- keep retry UX coherent after blocked prompts
- shape routed handoff results into downstream-safe payloads

Important behavior:

- low-risk prompt redaction is returned as hook context
- high-risk prompts show a choice block
- a short-lived pending prompt is remembered so a bare `allow`, `redact`, or `handoff` can apply to the previously blocked prompt
- successful handoff returns a `[LOCAL AGENT RESULT]` payload
- audit records include `handoff_route` before backend execution
- post-tool redaction uses true replacement where the harness supports it:
  - Claude Code: `hookSpecificOutput.updatedToolOutput`
  - Copilot CLI: `modifiedResult.textResultForLlm`
  - Codex: block with redacted feedback rather than claiming unsupported replacement

## Layer 5: Host integration

**Files:** `hooks/`, `install.sh`

This layer wires host-specific hook events to the Python entrypoint.

Responsibilities:

- connect host hook events to `privacy_router.hook_runner`
- keep shell glue thin
- avoid duplicating policy logic in wrappers
- preserve per-harness response contracts instead of treating all hook outputs as interchangeable

## Component responsibilities

```mermaid
flowchart TD
    A[privacy_router/main.py] --> A1[Model inference]
    A --> A2[Typed redaction]
    A --> A3[Health and filter API]

    B[privacy_router/hook_policy.py] --> B1[Decision logic]
    B --> B2[Audit logging]
    B --> B3[OpenClaw invocation]
    B --> B4[Handoff message shaping]

    C[privacy_router/handoff_router.py] --> C1[Route classification]
    C --> C2[Direct config loading]
    C --> C3[DIRECT backend dispatch]

    D[privacy_router/hook_runner.py] --> D1[Hook payload normalization]
    D --> D2[User-facing hook responses]
    D --> D3[Retry UX state]

    E[hooks/] --> E1[Host wiring]
    E --> E2[Thin shell wrappers]
```

## Request path

At a high level, requests move through the system like this:

1. A host hook script receives an event.
2. `privacy_router/hook_runner.py` normalizes the event.
3. `privacy_router/hook_policy.py` scans or classifies the content.
4. The policy layer decides `allow`, `redact`, `handoff`, or `block`.
5. If handoff is required, `privacy_router/handoff_router.py` chooses `DIRECT` or `OPENCLAW`.
6. The selected private backend returns raw backend text.
7. The hook adapter emits a host-compatible safe result.

## Repository map

- `privacy_router/main.py` - local filter service
- `privacy_router/hook_policy.py` - policy, OpenClaw routing, audit logging
- `privacy_router/handoff_router.py` - route selection and direct inference dispatch
- `privacy_router/hook_runner.py` - host-facing entrypoint
- `privacy_router/hook_models.py` - shared models and config types
- `hooks/` - portable hook scripts
- `tests/` - policy, router, runner, and service regressions

## Extension points

The current implementation is intentionally narrow, but the architecture leaves room for:

- alternate DIRECT-compatible backends through config-level command changes
- additional host hook integrations
- richer operational supervision around the local filter service
- additional private backends behind the routing layer without changing the user-facing choice model
