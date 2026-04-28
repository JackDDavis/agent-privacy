# Layered Privacy Routing System PRD

## Summary

This product is a layered privacy-routing system for AI-assisted workflows.

It is not just a classifier. The product combines:

- local sensitive-content detection
- redaction-aware policy decisions
- hook or interceptor enforcement at agent boundaries
- a trusted local-private handoff path
- safe return-path shaping back into the main workflow

The user-facing decision model remains simple:

- `allow`
- `redact`
- `handoff`

## Problem

AI workflows increasingly move through prompts, tool outputs, local files, and agent-to-agent messages. Without a clear privacy boundary, sensitive content either leaks to the wrong context or the workflow becomes unusably strict.

The implementation history here exposed a few concrete failure modes:

- degraded filter-service behavior being mistaken for policy behavior
- redaction and handoff semantics drifting over time
- retry UX that forced users to paste sensitive prompts twice
- local-private handoff failing because an incompatible OpenClaw binary was being resolved from `PATH`
- false positives on benign content such as standalone dates

## Product goal

Build a privacy layer that can sit between a main agent and a trusted local-private path while preserving workflow momentum.

The system should:

- keep safe work moving
- redact low-risk content automatically when appropriate
- stop and require explicit user choice for high-risk content
- hand full sensitive content to the trusted local-private path when requested
- return only the minimum safe downstream result

## Non-goals

This product is not trying to be:

- a full enterprise DLP platform
- a perfect detector of every sensitive token
- a new user-facing agent product with many routing modes
- a one-off coupling to a single host, shell, or local environment

## Current architecture

### 1. Local filter service

Implemented in `main.py`.

Responsibilities:

- run the local privacy model
- expose `/health` and `/filter`
- preserve useful structure where policy depends on it
- emit typed redactions

Current implementation notes:

- local paths are preserved
- ordinary URLs are preserved unless sensitive query or auth material must be masked
- `private_date` is treated as non-sensitive so date-only content stays unchanged

### 2. Policy and routing layer

Implemented in `hook_policy.py`.

Responsibilities:

- turn scan results into workflow decisions
- distinguish `allow`, `redact`, `handoff`, and `block`
- separate degraded-mode behavior from true privacy-policy decisions
- route local-private handoff requests
- shape returned local-agent output into a safe result

Current implementation notes:

- low-risk prompt content is generally redacted
- high-risk prompt content triggers a choice stop unless explicitly prefixed
- the handoff path now prefers a compatible local OpenClaw installation
- the OpenClaw CLI is invoked with JSON output and an explicit timeout budget

### 3. Hook adapter layer

Implemented in `hook_runner.py`.

Responsibilities:

- adapt host hook payloads to policy calls
- emit host-compatible hook responses
- preserve the simple user-facing decision model
- provide coherent retry UX after blocked prompts

Current implementation notes:

- low-risk prompt redaction is returned as hook context
- high-risk prompts show a choice block
- bare `allow`, `redact`, or `handoff` can reuse the most recently blocked prompt for a short window
- successful handoff returns a `[LOCAL AGENT RESULT]` summary

### 4. Host integration layer

Implemented through portable scripts under `hooks/` plus install and wiring helpers.

Responsibilities:

- wire host hook events to the Python entrypoint
- keep shell glue thin and portable
- avoid duplicating policy logic in wrappers

### 5. Local-private execution path

Currently implemented with OpenClaw.

Responsibilities:

- keep raw sensitive content on the trusted local path
- perform private reasoning or contextual inspection locally
- return a minimal safe downstream result

## Decision model

### Allow

Use when content is safe enough to continue unchanged.

### Redact

Use when content contains sensitive fragments but remains useful after sanitization.

### Handoff

Use when full raw content must stay on the local-private path.

For prompts, high-risk cases require explicit user choice before handoff. For tool-output and structural cases, policy can route directly.

### Block

Use when the system cannot safely continue, including some degraded-mode scenarios and structurally risky pre-bash commands.

## User experience requirements

1. Clean content should not be interrupted.
2. Low-risk content should prefer forward progress through redaction.
3. High-risk prompt content should stop with a clear choice.
4. The user should not have to re-paste the blocked prompt just to choose `allow`, `redact`, or `handoff`.
5. Handoff must return usable downstream context, not just a success or failure marker.
6. Degraded service behavior must be called out honestly instead of being disguised as policy.

## Current implementation status

Implemented now:

- local filter service
- policy decisions for prompt, tool-output, and pre-bash flows
- portable hook entrypoint
- OpenClaw handoff from the local-private path
- retry UX for blocked prompts
- date-only false-positive suppression

Not implemented yet:

- an internal handoff router that chooses between OpenClaw and a direct-inference backend
- a backend-agnostic local-private provider abstraction beyond config-level command overrides
- richer operational docs around deployment and process supervision

## Acceptance criteria for the current system

- email addresses are redacted in low-risk cases
- account numbers and secrets trigger explicit handoff-oriented flows
- bare retry commands work after a blocked prompt
- handoff returns a `[LOCAL AGENT RESULT]` payload
- date-only content is not treated as sensitive
- degraded mode is distinguishable from privacy-policy behavior

## Near-term roadmap

1. Improve public-facing docs and examples
2. Stabilize process supervision for the local filter service
3. Decide whether a direct-inference backend should be added behind `handoff`
4. If added, keep that backend choice internal rather than expanding the user-facing choice model