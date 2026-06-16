# PRD: Privacy Handoff Router

Date: 2026-04-27
Environment: WSL Codex environment (`/home/jack`, Ubuntu via WSL)
Agent: Codex

## Summary

Build the internal router behind the existing privacy flow so the user still sees only three outcomes:

- `continue`
- `redact`
- `handoff`

The router decides, inside `handoff`, whether to:

- use direct inference for simple summarization / shaping
- use OpenClaw for actionable, agentic, or context-heavy work

## Problem

We now know two facts:

1. Direct inference is much faster than the full OpenClaw path for simple shaping tasks.
2. OpenClaw is still the right choice when the response needs workspace context, tool use, or broader agent behavior.

The current privacy flow needs both backends, but the routing is not yet formalized. Without a router, handoff either pays unnecessary OpenClaw overhead or duplicates decision logic in ad hoc code.

## Goals

- Preserve the current three user-facing outcomes
- Keep the decision about backend choice internal to `handoff`
- Route simple privacy summaries to direct inference by default
- Route actionable tasks to OpenClaw
- Avoid leaking sensitive content into reasoning traces, logs, or fallback metadata
- Keep the routing deterministic and testable

## Non-Goals

- Adding a fourth user-facing option
- Replacing OpenClaw entirely
- Changing `redact` semantics
- Making the router perform general-purpose agent work
- Designing new privacy policy language

## User Experience

The user should still reason about the system as:

- `continue`: no privacy intervention needed
- `redact`: return a safe redacted version
- `handoff`: let the system decide the best private backend

The backend choice should not be exposed as a new user decision.

## Routing Policy

The `handoff` branch should classify the task into one of two internal paths:

### Direct inference

Use direct inference when the task is mainly:

- summarization
- minimal safe extraction
- redaction-aware shaping
- short withheld-note generation
- no tool use needed

Direct inference is a local/private backend, so eligibility is based on the
shape of the task rather than sensitivity alone. It may receive high-risk
content when the required output is a minimal shaped answer; it must not mirror
the source content back in its original shape.

### OpenClaw

Use OpenClaw when the task is mainly:

- file inspection
- command-aware analysis
- multi-step reasoning
- workspace-dependent context
- any task that benefits from agent tools or the OpenClaw workspace

## Functional Requirements

1. The hook contract remains `continue | redact | handoff`.
2. `handoff` internally chooses `direct` or `openclaw`.
3. Direct inference must be called with reasoning disabled.
4. Direct inference responses must not surface hidden reasoning text.
5. OpenClaw remains available for actionable or context-heavy tasks.
6. The router must be deterministic for the same input class.
7. The router must be testable without invoking the full hook stack.
8. Concurrent handoff calls must not reintroduce OpenClaw plugin-load races.

## Acceptance Criteria

- A prompt that only needs a safe summary routes to direct inference.
- A prompt or file result that needs agentic action routes to OpenClaw.
- Direct inference returns materially faster than OpenClaw for simple shaping tasks.
- Direct inference does not leak sensitive tokens in reasoning metadata.
- The hook layer still emits only the existing three user-facing outcomes.
- Concurrent handoff tests do not fail with the prior OpenClaw plugin contention signature.

## Safety Constraints

- Never log raw sensitive content from the router path unless explicitly required for local debugging.
- Treat direct inference output as untrusted until it is parsed into the expected safe shape.
- Treat OpenClaw as a private agent path, not a fallback for malformed direct output unless that fallback is explicitly implemented.

## Implementation Notes

- Prefer a small routing function that takes:
  - source type
  - command context
  - classification result
  - desired output shape
- Keep the direct inference prompt strict and minimal.
- Use the same shaped return format for both backends.
- Preserve the existing `[LOCAL AGENT RESULT]` presentation in hook responses.
- Serialize OpenClaw invocation if the path remains shared across concurrent requests.

## Metrics

Track:

- direct inference latency
- OpenClaw latency
- handoff success rate by backend
- hidden reasoning suppression success
- count of fallback-to-OpenClaw cases
- concurrency failures in handoff tests

## Open Questions

- What exact heuristic decides direct inference versus OpenClaw?
- Should direct inference be the default for all summary-only handoffs?
- Should OpenClaw be a strict fallback, or only used when the router marks the task as actionable?
- Do we want per-source rules for prompt, Bash output, and file content?
