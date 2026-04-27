# PRD: Privacy Handoff Router

## Status

This document is forward-looking.

It describes a possible internal router behind the existing `handoff` path, but that router is **not active in the current implementation**.

Today, the system uses OpenClaw as the local-private handoff backend.

## Why this document still exists

There is still a meaningful product question underneath the current implementation:

- should every handoff go to OpenClaw, or
- should some handoffs use a faster direct-inference backend for simple safe summarization/shaping?

The direct-inference path can be materially faster for simple shaping work, but it only makes sense if the environment actually has a compatible backend configured and if that backend can be kept private and deterministic enough for this use case.

## Current reality

Current implementation:

- user-facing choices remain `allow`, `redact`, and `handoff`
- `handoff` routes to OpenClaw
- OpenClaw is invoked locally from WSL
- returned content is reshaped into `[LOCAL AGENT RESULT]`

Not currently implemented:

- `handoff -> direct inference`
- an internal backend router
- OpenAI-compatible direct calls inside the handoff path

## Recommended position right now

Do **not** partially wire a direct-inference backend unless the environment actually has a stable compatible model endpoint available.

That means:

- do not ship dead code that appears active when it is not
- do not silently add a dependency on `/v1/chat/completions` if the environment does not actually provide that backend
- if future support is desired, document the integration point clearly but keep it disabled until it is real

If the team wants to sketch future support, it should be documented as:

- optional
- not enabled by default
- internal to `handoff`
- separate from the current OpenClaw path

## Proposed future architecture

If a direct-inference backend is added later, the internal `handoff` branch could choose between two private backends.

### Backend A: Direct inference

Use when the task is mainly:

- short safe summarization
- minimal safe extraction
- shaping a return payload
- no tool use needed
- no workspace inspection needed

Requirements:

- private/local or otherwise explicitly approved backend
- hidden reasoning disabled or suppressed
- strict output shaping
- deterministic handling for the same input class

### Backend B: OpenClaw

Use when the task is mainly:

- workspace-aware reasoning
- file inspection
- command-aware analysis
- multi-step local agent work
- anything that needs tools or agent memory

## Router requirements if implemented later

1. The user-facing contract must remain `allow | redact | handoff`.
2. Backend choice must remain internal to `handoff`.
3. Direct inference must be optional and disabled when no compatible backend is configured.
4. The system must never imply that direct inference is active when OpenClaw is actually handling the request.
5. Returned content must still use the same safe return-shaping contract.

## Decision for now

For the current repo state, the correct documented status is:

- OpenClaw is the active handoff backend.
- The router idea is a future enhancement.
- No direct-inference backend is active by default.