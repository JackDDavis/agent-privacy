# Feature Specification: PII Guard Shared Library & Thin-Adapter Re-Architecture

**Feature Branch**: `001-pii-guard-rehardening`
**Created**: 2026-05-12
**Status**: Draft
**Input**: User description: PLAN.md at /home/jack/agent-tools/pii-guard/PLAN.md

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Shared PII Logic Without Cross-Agent Imports (Priority: P1)

As a developer maintaining AI agent hooks, when I update PII classification logic, I want to change it in one place and have all three agents (Codex, Claude, Copilot) pick it up automatically, so that I don't risk agents diverging in their PII handling.

**Why this priority**: This is the foundation. Without a single shared library, every fix or policy change must be manually replicated in three places, creating drift and missed protections.

**Independent Test**: Can be tested by importing `pii_guard.classifier` from each agent's hook adapter and verifying a shared test suite passes under the shared venv without referencing any agent-specific directory.

**Acceptance Scenarios**:

1. **Given** the `pii_guard` package is installed in `/home/jack/.venvs/shared-tools`, **When** a Codex hook, a Claude hook, and a Copilot hook each call `pii_guard.classifier.classify()` on the same input, **Then** all three return the same risk level.
2. **Given** a developer updates `pii_guard/classifier.py`, **When** tests run for all three agent adapters, **Then** no adapter-specific logic overrides the shared classification result.
3. **Given** `.copilot/hooks/_filter_client.py` contains a thin re-export shim, **When** an existing Copilot hook imports from it, **Then** behavior is identical to importing from `pii_guard.client` directly.

---

### User Story 2 - Reliable Risk Classification With Correct Priority (Priority: P1)

As an agent operator, I want PII risk levels to compose correctly — High beats Medium beats Low — and I want deterministic pattern detection to catch obvious PII even when the remote model misses it, so that sensitive data is never silently passed through.

**Why this priority**: Incorrect risk precedence or missed deterministic patterns are the most likely failure modes in a PII guard. Shared tests that validate these behaviors protect all agents simultaneously.

**Independent Test**: Can be fully tested by running `pytest tests/test_classifier.py` using the shared venv. No agent adapters needed.

**Acceptance Scenarios**:

1. **Given** a string contains both an email (Medium) and a private key (High), **When** the classifier processes it, **Then** the result is `High`.
2. **Given** a string contains an SSN-like value, **When** the classifier runs with the remote model unavailable, **Then** the deterministic fallback still returns `High`.
3. **Given** a plain URL with no credentials in query parameters, **When** classified, **Then** the result is `None` or `Low` — not escalated.
4. **Given** a URL with `?token=abc123` in the query string, **When** classified, **Then** the result is `High` and the token value is redacted before any output.

---

### User Story 3 - CRUD-Aware Hook Policy (Priority: P2)

As an agent operator, I want the PII guard to scan file reads, command output, and document ingestion — but not normal agent generation output — so that agent work is not interrupted unnecessarily.

**Why this priority**: Scanning generation output adds latency and false positives without reducing risk. CRUD classification is the correct gate to apply before deciding whether to scan.

**Independent Test**: Can be tested via the installed-hook test suite by verifying generation-type events pass through and read/command-output events are scanned.

**Acceptance Scenarios**:

1. **Given** a Claude `PostToolUse` event for a `Read` tool call that returns a file with no PII, **When** the hook processes it, **Then** the content passes through without interruption.
2. **Given** a Claude `PostToolUse` event for a `Bash` tool call whose output contains an email, **When** the hook processes it, **Then** the email is redacted in the returned content.
3. **Given** a generation-type event (normal LLM output), **When** received by any agent hook, **Then** the PII guard does not scan it.

---

### User Story 4 - Safe Operational Reads Are Not Interrupted (Priority: P2)

As a developer debugging or configuring agent hooks, I want reads of hook scripts, skill files, config files, and shared tooling under trusted operational paths to pass without PII-guard interruption, so that I can inspect my own agent setup without being blocked.

**Why this priority**: Blocking operational reads destroys developer experience and breaks the hooks' own self-inspection during debugging.

**Independent Test**: Can be tested via installed-hook test suite by verifying reads of known trusted paths pass silently, while reads of known sensitive file types (`.env`, private key files) are still scanned even under a trusted root.

**Acceptance Scenarios**:

1. **Given** a read of `/home/jack/.codex/config.toml`, **When** processed by the PII hook, **Then** it passes without interruption.
2. **Given** a read of `/home/jack/.claude/hooks/some_hook.py`, **When** processed, **Then** it passes without interruption.
3. **Given** a read of `/home/jack/.codex/.env` (secret file under a trusted root), **When** processed, **Then** it is still scanned and any secrets are blocked.

---

### User Story 5 - Filter-Unavailable Fail-Closed Behavior (Priority: P2)

As an operator, when the remote PII filter service is unavailable, I want low-risk post-tool results to emit a warning with no content exposed, and high-risk content to be blocked with no content exposed, so that outages never cause silent data leaks.

**Why this priority**: Fail-open on outage would defeat the entire purpose of the guard.

**Independent Test**: Can be tested by mocking the filter endpoint as unavailable and asserting the correct response type (`warn` vs `block`) with no raw content in the response.

**Acceptance Scenarios**:

1. **Given** the filter service is unreachable and a post-tool result is low-risk, **When** the hook processes it, **Then** it emits a `warn` response with no content exposed.
2. **Given** the filter service is unreachable and a post-tool result contains a known-high-risk pattern, **When** the hook processes it, **Then** it emits a `block` response with no content exposed.

---

### User Story 6 - Session Resume Commands Bypass Prompt Scanning (Priority: P3)

As an agent operator, I want session resume prompts (`resume session <id>`, `codex resume <id>`) to bypass PII prompt scanning so that legitimate session management commands are never blocked.

**Why this priority**: Session resume is an operational command, not user data. Blocking it breaks normal agent workflow.

**Independent Test**: Can be tested by passing a session resume command string to the prompt-scan hook and verifying it passes without interruption.

**Acceptance Scenarios**:

1. **Given** a prompt of `resume session abc-123`, **When** processed by the pre-prompt hook, **Then** it passes without triggering PII scanning.
2. **Given** a prompt of `codex resume abc-123`, **When** processed, **Then** it passes without interruption.

---

### Edge Cases

- What happens when a token-like value appears in a trusted hook test fixture?
  - Should offer `allow`, `redact`, or `handoff` since it is a known test value in a trusted path.
- How does classification handle content beyond the scan cap?
  - A truncation warning is appended; content beyond the cap is not scanned.
- What happens when a malformed redaction placeholder appears in output?
  - The redaction module repairs malformed placeholders before returning content.
- What if a URL has both a credential in the authority section and a signed query parameter?
  - Both patterns are detected; the max-risk policy applies (High wins).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST provide a `pii_guard` Python package at `/home/jack/agent-tools/pii-guard/pii_guard/` containing `client`, `classifier`, `locations`, `redaction`, and `contracts` modules, installed as an editable package (`pip install -e`) into `/home/jack/.venvs/shared-tools` so adapters can `import pii_guard` without path manipulation.
- **FR-002**: System MUST ensure `.codex/hooks/`, `.copilot/hooks/`, and `.claude/hooks/` contain only thin adapter scripts that delegate to `pii_guard` — no shared PII logic in agent directories.
- **FR-002a**: `pii_guard.classifier` MUST expose `is_allow_prefix(text) -> bool` and `strip_allow_prefix(text) -> str`. Copilot and Claude Code adapters MUST use these to implement the `1:` bypass for low-risk prompts. The Codex adapter does NOT use the bypass (its low-risk flow is non-blocking via `additionalContext`).
- **FR-003**: `pii_guard.classifier` MUST return `High | Medium | Low | None` where `High` always takes precedence over `Medium` and `Low`.
- **FR-004**: `pii_guard.classifier` MUST use deterministic local patterns to detect SSN-like values, private keys, known token patterns, emails, phone numbers, and credential-bearing URLs before making network calls to the remote filter.
- **FR-005**: System MUST classify CRUD events and check safe-location status before deciding whether to invoke the PII guard, skipping generation-type events entirely.
- **FR-006**: Trusted operational reads (hook scripts, skill files, config files, agent tooling under defined trusted roots) MUST pass without interruption unless explicit high-risk patterns or known secret file types are detected.
- **FR-007**: When the remote filter service is unavailable, low-risk post-tool results MUST emit `warn` with no raw content; high-risk results MUST emit `block` with no raw content.
- **FR-008**: `pii_guard.contracts` MUST provide agent-specific response builders for Codex, Claude, and Copilot hook payload formats.
- **FR-009**: Plain URLs MUST NOT be treated as PII. URLs containing credential-bearing query parameters or authority-embedded credentials MUST be escalated to `High` with credential values redacted.
- **FR-010**: Token/key findings MUST offer context-appropriate options: known live-secret patterns → `block/handoff`; token-like values in prompts → `redact` or `handoff`; token-like values in command output → `redact` by default.
- **FR-011**: Session resume commands (`resume session <id>`, `codex resume <id>`) MUST bypass prompt scanning.
- **FR-012**: `pii_guard.redaction` MUST provide deterministic fallback redaction for content that the model missed, and MUST repair malformed redaction placeholders.
- **FR-013**: The handoff path MUST distinguish `model_transform` (moderate sensitivity, frontier model can process result) from `handoff_to_openclaw` (must not reach frontier model).
- **FR-014**: Content beyond the scan byte cap MUST trigger a truncation warning appended to the response; content beyond the cap is not scanned.
- **FR-015**: `.copilot/hooks/_filter_client.py` MUST remain as a thin re-export shim until all adapters reference `pii_guard.client` directly, then be deleted.

### Key Entities

- **RiskLevel**: `High | Medium | Low | None` — the output of classification; High always wins in composition.
- **CRUDEvent**: Classification of a hook trigger as read/write/execute/generate — determines whether PII scanning is invoked.
- **SafeLocation**: A trusted operational path root whose read-only inspections are exempt from routine PII scanning (subject to secret-file and explicit-high-risk overrides).
- **HandoffOutcome**: `model_transform | handoff_to_openclaw` — determines where processed content is routed.
- **AgentContract**: The hook response payload format per agent (Codex, Claude, Copilot).
- **RedactionPlaceholder**: A marker substituted for a sensitive value in content returned to the agent.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: All shared unit tests pass under `/home/jack/.venvs/shared-tools/bin/pytest` with zero failures.
- **SC-002**: Installed hook tests for Codex, Claude, and Copilot all pass, covering the full scenario matrix defined in the test plan.
- **SC-003**: A clean prompt (no PII) passes through any installed hook in under 200ms end-to-end (excluding remote filter latency).
- **SC-004**: When the remote filter service is available, 100% of high-risk test inputs are blocked or redacted — no silent pass-throughs.
- **SC-005**: When the remote filter service is unavailable, 100% of high-risk inputs produce a `block` with no raw content in any agent response.
- **SC-006**: Zero imports from `.codex/`, `.copilot/`, or `.claude/` directories exist in the shared `pii_guard` package (confirmed by grep).
- **SC-007**: Reads of all defined trusted operational paths produce no hook interruption in the installed-hook test suite.

## Assumptions

- Shared code belongs in `/home/jack/agent-tools/pii-guard/pii_guard/`. No shared PII logic goes into any agent-specific directory.
- The `pii_guard` package is installed as an editable install (`pip install -e /home/jack/agent-tools/pii-guard`) into the shared venv at `/home/jack/.venvs/shared-tools`. All adapter hooks use `import pii_guard` directly — no `sys.path` manipulation required.
- The shared venv at `/home/jack/.venvs/shared-tools` has `pytest` and `requests` installed and will not be modified by this work beyond the editable install.
- The remote filter endpoint remains `http://192.168.136.228:8005`.
- `.copilot/hooks/_filter_client.py` is kept as a temporary re-export shim and deleted only after all adapters are updated.
- The full handoff router (OpenClaw routing, model_transform dispatch) is a separate future effort; this feature only defines the `model_transform` vs `handoff_to_openclaw` split in the contracts module.
- The Claude Code `PostToolUse` hook fires on `Bash`, `Read`, `Edit`, and `Write` — not Bash only. CRUD classification must cover all four.
- No direct OpenClaw or inference calls are added to the PII guard path in this hardening pass.
- The `pii_guard` shared library contains no logging. Each agent adapter manages its own debug output (the Copilot adapter retains its existing `hook_debug.log`; Codex and Claude adapters have no debug log).

## Clarifications

### Session 2026-05-12

- Q: How should the `pii_guard` package be made available to agent hook adapters? → A: Editable install (`pip install -e`) into the shared venv; adapters use `import pii_guard` with no `sys.path` manipulation.
- Q: Should the `1:` allow-prefix bypass be generalized into the shared library? → A: Yes — `is_allow_prefix()` and `strip_allow_prefix()` go into `pii_guard.classifier`; wired into Copilot and Claude Code adapters only (Codex uses non-blocking `additionalContext` flow, bypass not needed).
- Q: Should `pii_guard` include shared logging? → A: No — no logging in the shared library; adapters handle their own debug output as they do today.
