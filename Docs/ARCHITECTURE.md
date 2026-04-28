# Architecture

## Purpose

`privacy-filter` is a layered privacy-routing system for AI-assisted workflows.

Its job is to sit between a main agent workflow and a trusted local-private path, then decide whether content should:

- continue unchanged
- continue in redacted form
- be handed off to a local-private agent
- be blocked

The implementation is intentionally split into a few small layers rather than one large hook script.

## System overview

```mermaid
flowchart LR
    Host[Host hook environment] --> Runner[hook_runner.py\nHook adapter]
    Runner --> Policy[hook_policy.py\nPolicy and routing]
    Policy --> Filter[main.py\nLocal filter service]
    Policy -->|handoff| Local[OpenClaw\nLocal-private backend]
    Filter --> Policy
    Local --> Policy
    Policy --> Runner
    Runner --> Host
```

## Layer 1: Local filter service

**File:** `main.py`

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

## Layer 2: Policy and routing

**File:** `hook_policy.py`

This layer converts scan results into workflow decisions.

Responsibilities:

- classify prompt and tool-output events
- distinguish low-risk redaction from high-risk handoff
- separate degraded-mode behavior from privacy-policy behavior
- route local-private handoff requests
- shape returned local-agent output into a safe downstream result

Important behavior:

- clean content -> allow
- low-risk content -> redact
- high-risk prompt content -> explicit choice before handoff
- the handoff path prefers a compatible local OpenClaw installation over incompatible PATH entries
- OpenClaw is invoked with structured output and an explicit timeout budget

## Layer 3: Hook adapter

**File:** `hook_runner.py`

This is the host-facing adapter used by supported hook environments.

Responsibilities:

- translate hook payloads into policy calls
- emit hook-compatible responses
- preserve the simple user-facing decision model
- keep retry UX coherent after blocked prompts

Important behavior:

- low-risk prompt redaction is returned as hook context
- high-risk prompts show a choice block
- a short-lived pending prompt is remembered so a bare `allow`, `redact`, or `handoff` can apply to the previously blocked prompt
- successful handoff returns a `[LOCAL AGENT RESULT]` payload

## Layer 4: Host integration

**Files:** `hooks/`, `install.sh`

This layer wires host-specific hook events to the Python entrypoint.

Responsibilities:

- connect host hook events to `hook_runner.py`
- keep shell glue thin
- avoid duplicating policy logic in wrappers

## Layer 5: Local-private execution path

**Current backend:** OpenClaw

Responsibilities:

- receive full sensitive content on the trusted local path
- perform private reasoning or contextual inspection locally
- return only a minimum safe summary or actionable result needed downstream

## Component responsibilities

```mermaid
flowchart TD
    A[main.py] --> A1[Model inference]
    A --> A2[Typed redaction]
    A --> A3[Health and filter API]

    B[hook_policy.py] --> B1[Decision logic]
    B --> B2[Handoff routing]
    B --> B3[Return shaping]

    C[hook_runner.py] --> C1[Hook payload normalization]
    C --> C2[User-facing hook responses]
    C --> C3[Retry UX state]

    D[hooks/] --> D1[Host wiring]
    D --> D2[Thin shell wrappers]

    E[OpenClaw] --> E1[Private reasoning]
    E --> E2[Local contextual work]
```

## Request path

At a high level, requests move through the system like this:

1. Host hook script receives an event.
2. `hook_runner.py` normalizes the event.
3. `hook_policy.py` scans or classifies the content.
4. The policy layer decides `allow`, `redact`, `handoff`, or `block`.
5. If handoff runs, the local-private backend returns a safe shaped result.
6. The hook adapter emits a host-compatible response.

## Repository map

- `main.py` - local filter service
- `hook_policy.py` - policy, routing, return shaping
- `hook_runner.py` - host-facing entrypoint
- `hook_models.py` - shared models
- `hooks/` - portable hook scripts
- `tests/` - policy, runner, and service regressions

## Extension points

The current implementation is intentionally narrow, but the architecture leaves room for:

- alternate local-private backends through config-level command overrides
- additional host hook integrations
- richer operational supervision around the local filter service
- a future internal handoff router, if a second private backend is ever added