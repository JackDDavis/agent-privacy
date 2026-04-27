# Feature Specification: Layered Privacy Routing System

**Feature Branch**: `002-privacy-hook-implementation`  
**Created**: 2026-04-26  
**Status**: Draft  
**Input**: PRD — `Docs/PRD.md`; informed by `research.md`, `data-model.md`, `contracts/`, `quickstart.md`

---

## Clarifications

### Session 2026-04-26

- Q: Claude Code hook timeout is 60s; LocalAgentConfig.timeout default is 150s — how to resolve? → A: Lower LocalAgentConfig default timeout to 45s; document the 60s hook budget; users may override via agent.json.
- Q: Should Bash output coverage use PostToolUse or PreToolUse? → A: PreToolUse Bash hook, pattern-matched risky commands only; hook routes command execution to local agent so Claude never runs the command directly and never sees raw sensitive output.
- Q: Should HIGH_RISK_ENTITY_GROUPS be user-configurable or fixed in code? → A: Fixed constant in hook_policy.py — secret and account_number always trigger HANDOFF; all other entity groups auto-redact; no user configuration in this branch.
- Q: Should Read tool coverage use PreToolUse or PostToolUse? → A: Keep PostToolUse — the file path is needed by Claude for codebase navigation; PreToolUse would strip that context. PostToolUse filters the content body via redaction/additionalContext while leaving the path visible.
- Q: Should [allow] override inject a warning annotation into the prompt Claude sees? → A: No annotation — strip prefix and pass through silently; the override is recorded in the audit log only.

### Session 2026-04-26 (continued)

- Q: Should pre_bash intercept based on structural pattern matching only, or also scan the command text for PII? → A: Both — structural patterns (_is_secret_search, _is_bounded_read on untrusted paths) AND scan_text() on the command string; either condition triggers interception; requires ensure_server() in pre_bash pipeline.
- Q: pre_bash degraded mode when filter service unavailable — what behavior? → A: Structural block on degraded — commands matching risky structural patterns return [PRE-BASH DEGRADED] block with restart instructions; commands not matching any structural pattern pass through silently; scan_text() detection is skipped when the service is unavailable.
- Q: Can [redact] prefix override high-risk (HANDOFF-level) content? → A: [redact] on high-risk content is silently upgraded to [handoff] — hook strips the prefix, runs the handoff pipeline, and returns [LOCAL AGENT RESULT]; no rejection or explanation is shown; allows user to get help configuring sensitive items via the local agent without typing [handoff] explicitly.
- Q: Are verification commands (pytest, ruff, mypy, etc.) exempt from the PreToolUse Bash hook? → A: Yes — same exemption list as classify_bash_filter_failure(); these commands pass through pre_bash unchanged without structural pattern matching or scan_text().
- Q: What should route_to_local_agent() do when the local agent returns empty stdout? → A: Retry once — if the agent returns empty stdout on the first call, invoke it a second time; if the second call also returns empty, block with [HANDOFF FAILED] and an instruction to check agent config.

---

## User Scenarios & Testing

### User Story 1 — Fail-Closed Service Binding (Priority: P1)

The privacy filter service must bind only to `127.0.0.1:8005` (never `0.0.0.0`), and every path where the filter is unavailable or `pf` fails must produce an explicit block response — never silently pass content through.

**Why this priority**: These are constitution violations (Principles I and II). A service that binds to `0.0.0.0` exposes the filter to the local network. A fail-open hook leaks sensitive content to the public model. Both are correctness failures that undermine every other privacy guarantee. Nothing else is worth shipping until these are fixed.

**Independent Test**: `grep -r "0.0.0.0" /home/jack/privacy-filter/` returns no matches. Running the existing test suite with the filter service stopped produces BLOCK responses (not allow-through) from `classify_prompt_filter_failure()` and `classify_bash_filter_failure()` default case. Tests for degraded behavior pass.

**Acceptance Scenarios**:

1. **Given** `ensure_server()` starts uvicorn, **When** the process is launched, **Then** the bind address is `127.0.0.1` (not `0.0.0.0`) in `hook_policy.py`, `install.sh`, and both hook scripts.

2. **Given** the privacy filter service is unreachable, **When** `classify_prompt_filter_failure()` is called, **Then** it returns `action=BLOCK`, `degraded=True`, and a `matched_policy` of `"prompt_filter_unavailable"` — not `HANDOFF`.

3. **Given** the privacy filter service is unreachable, **When** `classify_bash_filter_failure()` is called for non-exempt content, **Then** it returns `action=BLOCK`, `degraded=True`, and `matched_policy="bash_filter_unavailable"` — not `HANDOFF`.

4. **Given** the `pf` CLI call fails inside a hook script, **When** the hook processes a prompt, **Then** the hook returns `{"continue": false, "stopReason": "[PRIVACY FILTER DEGRADED] ..."}` — it never exits 0 silently.

5. **Given** the service is degraded, **When** the hook emits a stop response, **Then** the `stopReason` includes instructions for restarting the service.

---

### User Story 2 — Structured Policy Decision Contract (Priority: P2)

Every call to `classify_prompt_policy()` or `classify_bash_policy()` returns a fully-populated `PolicyDecision` with all FR6 fields: `action`, `matched_policy`, `reason`, `risk_level`, `recommended_next_action`, `user_choices`, `redacted_output`, `handoff_result`, and `degraded`.

Additionally, `classify_prompt_policy()` must distinguish between low-risk redactable content (→ `REDACT`) and high-risk content (→ `HANDOFF`). The current behavior of routing all PII unconditionally to `HANDOFF` is wrong.

**Why this priority**: The structured contract is the foundation for every downstream behavior — user choice presentation, audit logging, return-path injection, and degraded-mode reporting all depend on it. Fixing `classify_prompt_policy()` is the most important single correctness fix: a prompt with a low-risk email should offer redaction, not auto-handoff.

**Independent Test**: Run `tests/test_hook_policy.py`. All `classify_*` functions return objects with all FR6 fields populated. `classify_prompt_policy()` with a low-risk email scan returns `action=REDACT` with `user_choices=["allow","redact","handoff"]`. With a `secret` or `account_number` span it returns `action=HANDOFF`.

**Acceptance Scenarios**:

1. **Given** a prompt containing only a private email address, **When** `classify_prompt_policy()` is called with the scan result, **Then** it returns `action=REDACT`, `risk_level="low"`, `user_choices=["allow","redact","handoff"]`, and `redacted_output` contains the sanitized prompt.

2. **Given** a prompt containing a `secret` entity (e.g. an API key), **When** `classify_prompt_policy()` is called, **Then** it returns `action=HANDOFF`, `risk_level="high"`, `user_choices=["handoff"]`.

3. **Given** a clean prompt with no PII, **When** `classify_prompt_policy()` is called, **Then** it returns `action=ALLOW`, `risk_level="none"`, `user_choices=null`.

4. **Given** any `classify_*` function returns a decision, **When** that decision is inspected, **Then** `risk_level`, `recommended_next_action`, `user_choices`, `redacted_output`, `handoff_result`, and `degraded` are all present (some may be null but must exist as fields).

5. **Given** `HookAction` enum, **When** inspected, **Then** it includes `BLOCK = "block"` in addition to ALLOW, REDACT, and HANDOFF.

---

### User Story 3 — Explicit User Choice in Claude Hooks (Priority: P3)

When a prompt or file output contains PII, the Claude hook presents a clear choice to the user (Allow / Redact / Handoff) using a prefix convention. Low-risk content is auto-redacted and the workflow continues. High-risk content blocks with a choice message. The user can override by prefixing their prompt with `[allow]`, `[redact]`, or `[handoff]`.

A new `hook_runner.py` entry point wires the policy engine to the Claude hook JSON contract, eliminating the current pattern of hook scripts calling `pf` directly and bypassing the policy engine entirely.

**Why this priority**: This is the primary user-facing fix described in the PRD. The current hooks produce either silent auto-redaction or opaque auto-handoff — the user has no visibility or control. Once the policy engine is correct (US2) and this hook runner is in place, the system behaves as designed.

**Independent Test**: Submit a prompt containing a low-risk email → Claude sees a redacted prompt with no interruption. Submit a prompt with an API key → Claude presents the three-option block message. Re-submit with `[allow]` prefix → original prompt passes through. Re-submit with `[handoff]` prefix → handoff path executes (even if local agent fails, the correct error message appears, not silent passthrough).

**Acceptance Scenarios**:

1. **Given** a prompt with a low-risk email and no prefix, **When** the UserPromptSubmit hook fires, **Then** the hook auto-redacts and returns `userPromptSubmitResult` with the sanitized prompt (quickstart Scenario 2).

2. **Given** a prompt with a high-risk secret and no prefix, **When** the hook fires, **Then** it returns `{"continue": false, "stopReason": "[PII GUARD] ..."}` listing the three options (quickstart Scenario 3).

3. **Given** a blocked prompt re-submitted with `[allow] ` prefix, **When** the hook fires, **Then** the prefix is stripped and the original prompt passes through unchanged (quickstart Scenario 4).

4. **Given** a blocked prompt re-submitted with `[redact] ` prefix containing only low-risk PII, **When** the hook fires, **Then** the prefix is stripped and the redacted version is returned as `userPromptSubmitResult`.

5a. **Given** a `[redact] ` prefixed prompt containing a high-risk entity (secret or account_number), **When** the hook fires, **Then** the action is silently upgraded to HANDOFF — the hook runs the handoff pipeline and returns a `[LOCAL AGENT RESULT]` response with no rejection or upgrade notice shown to the user.

5. **Given** a PostToolUse/Read event on a file containing a phone number, **When** the hook fires, **Then** it returns `additionalContext` with the redacted file content (quickstart Scenario 7).

6. **Given** both hook scripts (`pii-filter.sh`, `pii-filter-read.sh`), **When** inspected, **Then** they delegate entirely to `hook_runner.py` and contain no `pf` calls or inline JSON construction.

7. **Given** `hook_runner.py`, **When** called with `prompt` event and a clean payload, **Then** it exits 0 with no output (Claude passes the prompt through unchanged).

---

### User Story 4 — Round-Trip Private Processing via Handoff (Priority: P4)

When a `[handoff]` prefix is used or the policy engine decides `HANDOFF`, the system routes the full sensitive content to the configured local-private agent, receives a `MinimalSafeResult` (summary, actionable, withheld note), and injects that shaped result back into the Claude workflow so the main conversation can continue. The handoff is visible to the user — they see the shaped result, not a dead end.

**Why this priority**: Without a working round-trip, `HANDOFF` is indistinguishable from a block. This is the core missing capability from the current implementation — `route_to_openclaw()` exists in the code but is never called from any hook. This story makes handoff actually function end-to-end.

**Independent Test**: With OpenClaw running, submit a prompt with `[handoff]` prefix. Claude sees a `userPromptSubmitResult` beginning with `[LOCAL AGENT RESULT]` and containing a summary without raw PII. The audit log shows `action: "handoff"` with a `handoff_result` payload. The main workflow can continue from the returned context (quickstart Scenario 5).

**Acceptance Scenarios**:

1. **Given** a `[handoff]` prefixed prompt, **When** the hook fires, **Then** `route_to_local_agent()` is called with the full sensitive content and the result is returned as `userPromptSubmitResult` starting with `[LOCAL AGENT RESULT]`.

2. **Given** the local agent returns a response, **When** `shape_return_payload()` processes it, **Then** it produces a `MinimalSafeResult` with `summary`, and optionally `actionable` and `withheld` fields — no raw sensitive content.

3. **Given** the local agent command fails (non-zero exit or timeout), **When** `route_to_local_agent()` raises `RuntimeError`, **Then** the hook catches it and returns `{"continue": false, "stopReason": "[HANDOFF FAILED] ..."}` — not a silent passthrough.

4. **Given** a completed handoff, **When** the audit log is inspected, **Then** the entry has `action: "handoff"` and the `handoff_result` field populated in the decision metadata.

5. **Given** a Bash command matching a risky structural pattern OR containing PII in the command text, **When** the PreToolUse Bash hook fires, **Then** `hook_runner.py` routes the command to the local agent, receives a `MinimalSafeResult`, and returns `{"continue": false, "stopReason": "[LOCAL EXEC] {shaped_result}"}` — Claude never executes the command directly and never sees the raw output.

6. **Given** a Bash command that does NOT match a risky pattern (e.g., `git status`, `echo`, `ls`), **When** the PreToolUse hook fires, **Then** `hook_runner.py` exits 0 silently and Claude runs the command normally.

---

### User Story 5 — Configurable Local-Private Agent (Priority: P5)

The local-private agent path is driven by a `LocalAgentConfig` loaded from `~/.config/privacy-filter/agent.json`. The code no longer hardcodes OpenClaw CLI arguments. An operator can substitute any compatible local agent by editing the config file without touching source code.

**Why this priority**: The PRD explicitly requires the architecture not assume any specific local agent (FR1, FR7). OpenClaw is the current default and will continue to work unchanged — this story makes the seam explicit and configurable, fulfilling the generalization requirement without breaking existing behavior.

**Independent Test**: Create `~/.config/privacy-filter/agent.json` with a mock command (e.g. `echo '{"result":"test"}'`). Trigger a handoff. Verify the mock command is invoked instead of OpenClaw. Remove the config file and trigger handoff again — verify OpenClaw defaults are used.

**Acceptance Scenarios**:

1. **Given** no `~/.config/privacy-filter/agent.json` exists, **When** `load_local_agent_config()` is called, **Then** it returns `OPENCLAW_DEFAULT` with `command=["openclaw","agent","--agent","main"]`.

2. **Given** a valid `agent.json` with a custom command, **When** `load_local_agent_config()` is called, **Then** it returns a `LocalAgentConfig` reflecting the custom command.

3. **Given** `route_to_local_agent(config, ...)` is called, **When** it invokes the subprocess, **Then** it builds the command as `config.command + (["--json"] if config.use_json) + [config.message_flag, message]`.

4. **Given** the existing `route_to_openclaw()` function, **When** the codebase is inspected after this story is complete, **Then** it is either removed or delegates to `route_to_local_agent(OPENCLAW_DEFAULT, ...)` — no standalone hardcoded OpenClaw CLI invocation remains.

---

### Edge Cases

- **Skip scanning for resume commands**: Prompts that are session-resume commands (containing a session ID) must pass through without scanning (`should_skip_prompt_scan()` already handles this — must not regress).
- **OpenClaw control commands in Bash output**: `is_openclaw_control_command()` matches must continue to return ALLOW even in degraded mode (existing advisory exception — must not be changed to BLOCK).
- **Verification commands in degraded mode**: `pytest`, `ruff`, `mypy` etc. must continue to return ALLOW in `classify_bash_filter_failure()` (existing advisory exception).
- **Empty prompt**: Hook must exit 0 silently if the prompt field is absent or empty.
- **PreToolUse Bash — risky pattern with local agent failure**: If the command matches a risky pattern but the local agent fails, the hook MUST return `{"continue": false, "stopReason": "[HANDOFF FAILED] ..."}` — it MUST NOT fall back to letting Claude run the command directly (fail-closed, not fail-open).
- **PreToolUse Bash — OpenClaw control command exemption**: Commands matching `is_openclaw_control_command()` (e.g., `openclaw agent`, `openclaw sessions`) MUST pass through the PreToolUse hook unchanged, regardless of pattern matching.
- **PreToolUse Bash — verification command exemption**: Commands matching the verification exemption list (`pytest`, `ruff`, `mypy`, `black`, `flake8`, and equivalents — same set as `classify_bash_filter_failure()`) MUST pass through `pii-filter-pre-bash.sh` unchanged without structural pattern evaluation or `scan_text()`. This mirrors the PostToolUse advisory exception and prevents disruption to routine code-quality tooling.
- **PreToolUse coexistence with rtk hook**: The `pii-filter-pre-bash.sh` hook will run alongside the existing `rtk hook claude` PreToolUse hook; both must coexist without conflict (separate entries in `settings.json`).
- **PreToolUse Bash — degraded mode structural fallback**: When `ensure_server()` fails in the `pre_bash` pipeline, the hook falls back to structural-pattern-only evaluation: commands matching `_is_secret_search()` or `_is_bounded_read()` on untrusted paths return `{"continue": false, "stopReason": "[PRE-BASH DEGRADED] ..."}` with restart instructions; commands that match no structural pattern pass through silently. `scan_text()` detection is skipped entirely because the filter service is unavailable. This is deliberate: structural patterns are evaluated locally without the service; scan-based detection is impossible without it.
- **Read tool uses PostToolUse by design**: Unlike Bash (which uses PreToolUse to prevent Claude seeing raw output), Read uses PostToolUse so the file path remains in Claude's context for codebase navigation. The content body is filtered post-read; the path is intentionally preserved.
- **[redact] prefix silently upgraded to [handoff] for high-risk content**: When a `[redact]`-prefixed prompt is classified as high-risk (`secret` or `account_number` entity group), `hook_runner.py` MUST silently upgrade the action to `HANDOFF` — strip the prefix, execute the handoff pipeline, and return `[LOCAL AGENT RESULT]`. No rejection or upgrade notice is shown. Audit log records `matched_policy: "prompt_redact_upgraded_to_handoff"`. This allows the user to get configuration help involving sensitive credentials via the local agent without needing to explicitly type `[handoff]`.
- **Prefix case sensitivity**: `[Allow]`, `[REDACT]`, `[Handoff]` must be treated the same as lowercase versions.
- **Prefix in middle of prompt**: Prefix detection is anchored to the start of the prompt — a prefix elsewhere is not treated as intent.
- **[allow] override is silent**: When `[allow]` forces high-risk content through, the hook strips the prefix and passes the original prompt unchanged — no warning annotation is prepended. The override is recorded in the audit log (`matched_policy: "prompt_force_allowed"`); Claude receives no signal that an override occurred.
- **Local agent returns empty stdout**: `route_to_local_agent()` MUST retry once before failing — if the first subprocess call returns empty stdout (exit 0 but no output), the function invokes the agent a second time with the same input. If the second call also returns empty, `route_to_local_agent()` raises `RuntimeError`, which the hook catches and converts to `{"continue": false, "stopReason": "[HANDOFF FAILED] Local agent returned no output after retry. Check agent config at ~/.config/privacy-filter/agent.json."}`. Non-zero exit codes and timeouts do NOT retry — they fail immediately.
- **Multiple high-risk entity types**: A prompt with both a `secret` and `private_person` span must still route to HANDOFF (highest risk wins).

---

## Requirements

### Functional Requirements

- **FR-001**: Service MUST bind exclusively to `127.0.0.1:8005` in all start paths (hook_policy.py, install.sh, hook scripts).
- **FR-002**: Every filter-failure path MUST return `BLOCK + degraded=True` for non-exempt content — no fail-open.
- **FR-003**: `classify_prompt_policy()` MUST return `REDACT` for low-risk PII (no high-risk entity groups) and `HANDOFF` for high-risk PII (`secret`, `account_number`). `HIGH_RISK_ENTITY_GROUPS` is a fixed constant in `hook_policy.py` — not user-configurable in this branch. Changes to the boundary require a constitution amendment.
- **FR-004**: All `classify_*` functions MUST return a `PolicyDecision` with all FR6 fields populated: `action`, `matched_policy`, `reason`, `risk_level`, `recommended_next_action`, `user_choices`, `redacted_output`, `handoff_result`, `degraded`.
- **FR-005**: `HookAction` enum MUST include `BLOCK` as a fourth value alongside ALLOW, REDACT, HANDOFF.
- **FR-006**: Hook scripts MUST present `[allow]` / `[redact]` / `[handoff]` prefix options to the user when a choice is required.
- **FR-007**: Hook scripts MUST strip recognized prefixes before passing content downstream.
- **FR-008**: A new `hook_runner.py` MUST serve as the single Python entry point for `pii-filter.sh`, `pii-filter-read.sh`, and `pii-filter-pre-bash.sh`, handling `prompt`, `tool_output`, and `pre_bash` events respectively.
- **FR-009**: `route_to_local_agent()` MUST accept a `LocalAgentConfig` parameter — no hardcoded OpenClaw CLI calls in the function body.
- **FR-010**: `shape_return_payload()` MUST return a `MinimalSafeResult` containing no raw sensitive content from the original input.
- **FR-011**: `load_local_agent_config()` MUST read from `~/.config/privacy-filter/agent.json` and fall back to `OPENCLAW_DEFAULT` when the file is absent.
- **FR-012**: A failed handoff (agent subprocess error/timeout) MUST produce a `{"continue": false}` hook response — not a silent passthrough.
- **FR-013**: All new and changed logic MUST have test coverage before the task is closed (Constitution Principle V).
- **FR-014**: `LocalAgentConfig` default `timeout` MUST be 45 seconds. This ensures `hook_runner.py` completes within the Claude Code hook process budget of 60 seconds. Users who need longer agent timeouts MUST set a custom `timeout` in `~/.config/privacy-filter/agent.json`.
- **FR-015**: A PreToolUse Bash hook (`pii-filter-pre-bash.sh`) MUST intercept Bash commands when EITHER (a) the command matches a risky structural pattern (`_is_secret_search()` or `_is_bounded_read()` on untrusted paths) OR (b) `scan_text()` detects PII in the command string itself. The `pre_bash` pipeline MUST call `ensure_server()` before scanning. The hook MUST redirect execution to the local-private agent via `route_to_local_agent()` and return `{"continue": false, "stopReason": "[LOCAL EXEC] {shaped_result}"}` so Claude never executes the command directly. Commands matching `is_openclaw_control_command()` are exempt and MUST pass through unchanged without scanning. Commands matching the verification exemption list (`pytest`, `ruff`, `mypy`, `black`, `flake8`, and equivalents) are likewise exempt and MUST pass through without structural pattern evaluation or `scan_text()`.
- **FR-018**: `route_to_local_agent()` MUST retry exactly once when the agent subprocess exits 0 but returns empty stdout. On a second consecutive empty response it MUST raise `RuntimeError`. Non-zero exit codes and timeout errors MUST fail immediately without retry.
- **FR-017**: When a `[redact]` prefix is present but `classify_prompt_policy()` returns `HANDOFF` (high-risk entity detected), `hook_runner.py` MUST silently upgrade the action to `HANDOFF`: strip the `[redact]` prefix, execute the handoff pipeline, return `[LOCAL AGENT RESULT]`. Audit log MUST record `matched_policy: "prompt_redact_upgraded_to_handoff"`. No rejection or upgrade notification is presented to the user.
- **FR-016**: When `ensure_server()` fails in the `pre_bash` pipeline, the hook MUST fall back to structural-pattern-only evaluation (degraded mode). Commands matching `_is_secret_search()` or `_is_bounded_read()` on untrusted paths MUST return `{"continue": false, "stopReason": "[PRE-BASH DEGRADED] The privacy filter service is unreachable. ..."}` with restart instructions and `degraded=True` in the audit log. Commands that match NO structural pattern MUST pass through silently (exit 0). `scan_text()` MUST NOT be called in degraded mode. This is the `classify_bash_filter_failure()` analog for the `pre_bash` event — fail-closed on pattern-matched commands, passthrough on unclassifiable commands.

### Key Entities

- **PolicyDecision**: The structured outcome of any classification call. Fields defined in `contracts/policy-decision.md`. Extended from current `PolicyDecisionBase` with FR6 additions.
- **HookAction**: Enum of `allow`, `redact`, `handoff`, `block`. `block` is internal only; `allow`/`redact`/`handoff` are user-facing choices.
- **RiskLevel**: Enum of `none`, `low`, `medium`, `high`. Derived from classifier span entity groups.
- **MinimalSafeResult**: The only payload returned from the local-private agent path to the main workflow. Contains `summary`, `actionable`, `withheld` — no raw PII.
- **LocalAgentConfig**: Configurable command spec for the local-private agent. Loaded from `~/.config/privacy-filter/agent.json`. Default `timeout` is **45 seconds** (fits within the 60s Claude Code hook budget; override via `agent.json`).
- **HandoffRequest**: The structured message passed to the local agent. Contains `source`, `command`, `content`, `reason`.
- **FilterScanResult**: Unchanged. Output of `scan_text()` — the classifier's view of the content.

---

## Success Criteria

### Measurable Outcomes

- **SC-001**: `grep -r "0.0.0.0" /home/jack/privacy-filter/` returns zero matches across all source files and scripts.
- **SC-002**: The full `pytest tests/` suite passes after all changes with no regressions.
- **SC-003**: All 7 quickstart scenarios in `quickstart.md` produce their documented expected output when tested manually against a running filter service.
- **SC-004**: The audit log at `/tmp/privacy-hook-decisions.jsonl` contains all FR6 fields in every entry written after the feature is complete.
- **SC-005**: A prompt with a low-risk email address passes through Claude Code without a user interruption (auto-redacted) — current behavior requires interruption or silent handoff.
- **SC-006**: A prompt with a high-risk secret triggers the three-option choice message, not a silent auto-handoff.
- **SC-007**: A `[handoff]` prefixed prompt produces a `[LOCAL AGENT RESULT]` response visible in the Claude conversation when OpenClaw is running.
- **SC-008**: Running the system with a custom `agent.json` pointing to a mock command routes handoffs to the mock — no source code change required.
- **SC-009**: `LocalAgentConfig` default timeout is 45 seconds. A handoff to a mock agent that sleeps 46 seconds produces `[HANDOFF FAILED]`; a mock agent that responds in 44 seconds produces `[LOCAL AGENT RESULT]`.

---

## Assumptions

- The `openai/privacy-filter` transformer model (already loaded in `main.py`) is unchanged — this feature does not modify the classifier itself.
- OpenClaw is the default local-private agent and must continue to work with no config file present.
- Claude Code (classic hook format) is the only host environment in scope for this branch. Codex hook integration is a parallel effort and is explicitly out of scope.
- The `pf` CLI (`/home/jack/.local/bin/pf`) continues to work as a standalone tool — this feature does not change its behavior, only stops using it inside hook scripts.
- `~/.config/privacy-filter/` directory will be created by `load_local_agent_config()` on first write if it does not exist.
- The three exempt patterns in `classify_bash_filter_failure()` (OpenClaw control commands, verification commands, trusted bounded reads) are intentional advisory exceptions and must not be changed to BLOCK.
- Python 3.11+ is the runtime; no new dependencies beyond what is already in `requirements.txt`.
- A `settings.json` PreToolUse Bash entry for `pii-filter-pre-bash.sh` will coexist with the existing `rtk hook claude` PreToolUse Bash hook; Claude Code executes multiple hooks for the same event in sequence.
- The Claude Code hook process budget is 60 seconds (as configured in `settings.json` `timeout` field). `LocalAgentConfig.timeout` defaults to 45s to stay within this budget; the 15s margin covers hook startup, filter scan, and response serialization. Handoffs to slow local agents may fail with `[HANDOFF FAILED]` until the user lowers their agent's response time or increases the hook timeout in `settings.json`.
