# Tasks: Layered Privacy Routing System

**Input**: Design documents from `specs/002-privacy-hook-implementation/`  
**Branch**: `002-privacy-hook-implementation`  
**Prerequisites**: plan.md ✓, spec.md ✓, research.md ✓, data-model.md ✓, contracts/ ✓, quickstart.md ✓

**Tests**: Included — FR-013 explicitly requires test coverage for all new/changed logic before any task closes.

**Organization**: Tasks grouped by user story. Each story is independently testable.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: User story label (US1–US5)
- Exact file paths included in all descriptions

---

## Phase 1: Setup

**Purpose**: Establish a clean baseline before making any changes.

- [ ] T001 Confirm test suite baseline passes with `pytest tests/ -q` in /home/jack/privacy-filter/ and record any pre-existing failures

**Checkpoint**: Baseline recorded — any failure after this point is a regression.

---

## Phase 2: Foundational — Data Model (hook_models.py)

**Purpose**: All new Pydantic models and enums that every subsequent phase depends on. MUST be complete before any user story work starts.

**⚠️ CRITICAL**: No user story tasks can begin until this phase is complete.

- [ ] T002 [P] Add `HookAction.BLOCK = "block"` to the HookAction enum in /home/jack/privacy-filter/hook_models.py
- [ ] T003 [P] Add `RiskLevel` enum (none/low/medium/high) to /home/jack/privacy-filter/hook_models.py
- [ ] T004 Extend `PolicyDecisionBase` with FR6 fields (`risk_level: RiskLevel`, `recommended_next_action: str`, `user_choices: list[str] | None`, `redacted_output: str | None`, `handoff_result: MinimalSafeResult | None`, `degraded: bool`) in /home/jack/privacy-filter/hook_models.py — depends on T002, T003
- [ ] T005 [P] Add `MinimalSafeResult` model (summary, actionable, withheld) to /home/jack/privacy-filter/hook_models.py
- [ ] T006 [P] Add `LocalAgentConfig` model (command, message_flag, use_json, timeout=45) to /home/jack/privacy-filter/hook_models.py
- [ ] T007 [P] Add `HandoffRequest` model (source, command, content, reason) to /home/jack/privacy-filter/hook_models.py
- [ ] T008 Add tests for HookAction.BLOCK, RiskLevel enum values, all FR6 fields on PolicyDecisionBase, MinimalSafeResult, LocalAgentConfig (default timeout=45), HandoffRequest in /home/jack/privacy-filter/tests/test_hook_models.py

**Checkpoint**: All new models importable and tested. `pytest tests/test_hook_models.py` passes.

---

## Phase 3: User Story 1 — Fail-Closed Service Binding (Priority: P1) 🎯 MVP

**Goal**: Every start path binds to 127.0.0.1 only; every filter-failure path returns BLOCK+degraded rather than HANDOFF or fail-open.

**Independent Test**: `grep -r "0.0.0.0" /home/jack/privacy-filter/` returns zero matches. With the filter service stopped, `pytest tests/test_hook_policy.py -k "filter_failure"` passes and confirms BLOCK+degraded responses.

- [ ] T009 [P] [US1] Fix `ensure_server()` to use `"--host", "127.0.0.1"` instead of `"--host", "0.0.0.0"` in /home/jack/privacy-filter/hook_policy.py
- [ ] T010 [P] [US1] Fix uvicorn start command to use `--host 127.0.0.1` instead of `--host 0.0.0.0` in /home/jack/privacy-filter/install.sh
- [ ] T011 [P] [US1] Fix `classify_prompt_filter_failure()` to return `action=BLOCK, degraded=True, matched_policy="prompt_filter_unavailable"` (was: HANDOFF) in /home/jack/privacy-filter/hook_policy.py
- [ ] T012 [P] [US1] Fix `classify_bash_filter_failure()` default case to return `action=BLOCK, degraded=True, matched_policy="bash_filter_unavailable"` (was: HANDOFF) in /home/jack/privacy-filter/hook_policy.py
- [ ] T013 [US1] Add tests verifying `classify_prompt_filter_failure()` returns BLOCK+degraded=True and `classify_bash_filter_failure()` default returns BLOCK+degraded=True; verify existing advisory exceptions (openclaw control, verification commands) still return ALLOW in /home/jack/privacy-filter/tests/test_hook_policy.py

**Checkpoint**: SC-001 passes (no 0.0.0.0). US1 acceptance scenarios 2–4 verified.

---

## Phase 4: User Story 2 — Structured Policy Decision Contract (Priority: P2)

**Goal**: `classify_prompt_policy()` correctly separates REDACT (low-risk) from HANDOFF (high-risk). Every `classify_*` call returns a fully-populated FR6 PolicyDecision.

**Independent Test**: `pytest tests/test_hook_policy.py -k "classify_prompt"` — low-risk email scan returns REDACT with user_choices=["allow","redact","handoff"]; secret/account_number scan returns HANDOFF with risk_level="high"; clean prompt returns ALLOW with risk_level="none".

- [ ] T014 [US2] Rewrite `classify_prompt_policy()` to return REDACT for low-risk PII (no HIGH_RISK_ENTITY_GROUPS span), HANDOFF for high-risk PII (secret or account_number span), ALLOW for clean prompts — with all FR6 fields populated in /home/jack/privacy-filter/hook_policy.py
- [ ] T015 [US2] Populate all FR6 fields (`risk_level`, `recommended_next_action`, `user_choices`, `redacted_output`, `handoff_result=None`, `degraded`) in `classify_bash_policy()` and all remaining `classify_*` functions in /home/jack/privacy-filter/hook_policy.py
- [ ] T016 [US2] Add tests for `classify_prompt_policy()`: REDACT path (low-risk email), HANDOFF path (secret entity), ALLOW path (clean); verify `risk_level`, `user_choices`, `redacted_output` values in /home/jack/privacy-filter/tests/test_hook_policy.py
- [ ] T017 [US2] Add tests verifying all FR6 fields are present and non-null (where required) on returns from `classify_bash_policy()` and all `classify_*` functions in /home/jack/privacy-filter/tests/test_hook_policy.py

**Checkpoint**: SC-005 (low-risk email auto-redacts) and SC-006 (high-risk secret shows choice) both testable from policy layer.

---

## Phase 5: User Story 3 — Explicit User Choice in Claude Hooks (Priority: P3)

**Goal**: `hook_runner.py` exists as the single Python entry point. Prefix detection, auto-redact, and choice-block work end-to-end. Hook scripts are thin wrappers. Handoff execution is a stub (block with message) — full handoff routing is wired in US4.

**Independent Test**: Submit low-risk email via hook → Claude sees redacted prompt, no interruption. Submit API key → three-option block message. Re-submit with `[allow]` → passes through. Re-submit with `[redact]` on high-risk → treated as handoff (stub block acceptable until US4). `pii-filter.sh` and `pii-filter-read.sh` contain no `pf` calls.

- [ ] T018 [US3] Create /home/jack/privacy-filter/hook_runner.py with `prompt` event pipeline: parse payload, case-insensitive prefix detection ([allow]/[redact]/[handoff]), call `ensure_server()`, call `scan_text()`, call `classify_prompt_policy()`, route to ALLOW/auto-redact/choice-block/degraded-block; handoff execution is a stub returning the choice-block message (wired in US4)
- [ ] T019 [US3] Implement `tool_output` event pipeline in /home/jack/privacy-filter/hook_runner.py: parse tool_name and tool_response, call ensure_server, scan_text, classify_bash_policy, route to allow/additionalContext-redact/degraded-block
- [ ] T020 [US3] Implement `[redact]`-to-HANDOFF upgrade for high-risk content (FR-017) in /home/jack/privacy-filter/hook_runner.py: when prefix=[redact] and decision=HANDOFF, strip prefix and proceed with handoff pipeline; audit log records `matched_policy: "prompt_redact_upgraded_to_handoff"`
- [ ] T021 [P] [US3] Rewrite /home/jack/.claude/hooks/pii-filter.sh to be a thin wrapper: read stdin, call `python3 /home/jack/privacy-filter/hook_runner.py prompt "$payload"`, echo output; remove all pf calls and inline JSON construction
- [ ] T022 [P] [US3] Rewrite /home/jack/.claude/hooks/pii-filter-read.sh to delegate to `hook_runner.py tool_output`; remove all pf calls and inline JSON construction in /home/jack/.claude/hooks/pii-filter-read.sh
- [ ] T023 [US3] Add tests for `prompt` pipeline in /home/jack/privacy-filter/tests/test_hook_runner.py: allow (clean prompt), auto-redact (low-risk email no prefix), choice-block (high-risk secret no prefix), degraded-block (service unreachable)
- [ ] T024 [P] [US3] Add tests for `tool_output` pipeline in /home/jack/privacy-filter/tests/test_hook_runner.py: allow (clean file), additionalContext-annotate (file with PII), degraded-block (service unreachable)
- [ ] T025 [US3] Add test for [redact] prefix on high-risk content silently upgraded to handoff (produces handoff response, not redacted output) in /home/jack/privacy-filter/tests/test_hook_runner.py

**Checkpoint**: `pii-filter.sh` and `pii-filter-read.sh` contain no `pf` calls. US3 acceptance scenarios 1–4, 6, 7 verified.

---

## Phase 6: User Story 4 — Round-Trip Private Processing via Handoff (Priority: P4)

**Goal**: Handoff executes end-to-end: prompt/tool_output pipeline calls `route_to_local_agent()`, shapes the result via `shape_return_payload()`, and injects `[LOCAL AGENT RESULT]`. PreToolUse Bash hook intercepts risky commands before Claude runs them.

**Independent Test**: `[handoff]` prefixed prompt produces `[LOCAL AGENT RESULT]` in conversation. Mock agent returning empty stdout is retried once; second empty triggers `[HANDOFF FAILED]`. A Bash command matching `_is_secret_search()` produces `[LOCAL EXEC]` block. Degraded pre_bash with structural match produces `[PRE-BASH DEGRADED]`. Degraded pre_bash with no structural match exits 0.

- [ ] T026 [P] [US4] Implement `route_to_local_agent(config: LocalAgentConfig, request: HandoffRequest) -> str` in /home/jack/privacy-filter/hook_policy.py: build subprocess command, run with timeout, retry once on empty stdout (FR-018), raise RuntimeError on second empty or non-zero exit; do not retry on timeout or non-zero exit
- [ ] T027 [P] [US4] Implement `shape_return_payload(raw_text: str) -> MinimalSafeResult` in /home/jack/privacy-filter/hook_policy.py: extract summary/actionable/withheld via heuristic parsing (labeled sections or full-text fallback); preserve `_extract_openclaw_text()` and call it internally
- [ ] T028 [US4] Wire handoff execution into `prompt` pipeline in /home/jack/privacy-filter/hook_runner.py: on HANDOFF decision (or [handoff]/upgraded-[redact] prefix), call `route_to_local_agent()`, call `shape_return_payload()`, return `userPromptSubmitResult` starting with `[LOCAL AGENT RESULT]`; catch RuntimeError and return `[HANDOFF FAILED]` block
- [ ] T029 [US4] Implement `pre_bash` event pipeline in /home/jack/privacy-filter/hook_runner.py: check verification exemptions (pytest/ruff/mypy/black/flake8) and `is_openclaw_control_command()` — pass through if exempt; call `ensure_server()` — if fails, apply degraded structural-only fallback (FR-016: pattern-match only, scan_text skipped, pattern-match → PRE-BASH DEGRADED block, no match → exit 0); if service available, call `scan_text()` on command string, check `_is_secret_search()` and `_is_bounded_read()`, on intercept call `route_to_local_agent()` and return `[LOCAL EXEC]` block; catch RuntimeError → `[HANDOFF FAILED]` block (never fall-through to letting Claude run the command)
- [ ] T030 [P] [US4] Create /home/jack/.claude/hooks/pii-filter-pre-bash.sh: `#!/usr/bin/env bash`, `set -euo pipefail`, read stdin into `$payload`, call `python3 /home/jack/privacy-filter/hook_runner.py pre_bash "$payload"`, echo output; no inline logic
- [ ] T031 [P] [US4] Add `pii-filter-pre-bash.sh` as a PreToolUse Bash hook entry in /home/jack/.claude/settings.json alongside the existing rtk hook entry
- [ ] T032 [P] [US4] Add tests for `route_to_local_agent()` in /home/jack/privacy-filter/tests/test_hook_policy.py: success path (mock subprocess returning JSON), failure path (non-zero exit raises RuntimeError immediately without retry), empty-stdout-then-success (retries once and returns), empty-stdout-twice (raises RuntimeError)
- [ ] T033 [P] [US4] Add tests for `shape_return_payload()` in /home/jack/privacy-filter/tests/test_hook_policy.py: structured response with labeled sections (summary/actionable/withheld extracted), plain text response (becomes summary, others null), empty string (handled without raising)
- [ ] T034 [US4] Add tests for `pre_bash` pipeline in /home/jack/privacy-filter/tests/test_hook_runner.py: verification command exempt (exit 0), openclaw control exempt (exit 0), structural pattern match intercept ([LOCAL EXEC] returned, Claude does not run command), scan_text match intercept, no match (exit 0), degraded+structural-match ([PRE-BASH DEGRADED] block), degraded+no-match (exit 0), local agent fails on intercept ([HANDOFF FAILED] — not fall-through)

**Checkpoint**: SC-007 ([handoff] produces [LOCAL AGENT RESULT]). Pre_bash intercepts risky commands. US4 acceptance scenarios 1–6 verified.

---

## Phase 7: User Story 5 — Configurable Local-Private Agent (Priority: P5)

**Goal**: `load_local_agent_config()` reads `~/.config/privacy-filter/agent.json` and falls back to `OPENCLAW_DEFAULT` (timeout=45). `route_to_local_agent()` uses only `LocalAgentConfig` — no hardcoded OpenClaw args in the function body.

**Independent Test**: Create `~/.config/privacy-filter/agent.json` pointing to `echo '{"summary":"test"}'`. Trigger handoff. Confirm mock command is invoked. Remove file. Trigger again. Confirm OpenClaw defaults are used. SC-009: mock agent sleeping 46s produces [HANDOFF FAILED]; sleeping 44s produces [LOCAL AGENT RESULT].

- [ ] T035 [P] [US5] Implement `load_local_agent_config() -> LocalAgentConfig` in /home/jack/privacy-filter/hook_policy.py: read `~/.config/privacy-filter/agent.json`, parse as LocalAgentConfig, return OPENCLAW_DEFAULT on FileNotFoundError or JSON parse error
- [ ] T036 [P] [US5] Define `OPENCLAW_DEFAULT = LocalAgentConfig(command=["openclaw","agent","--agent","main"], message_flag="--message", use_json=True, timeout=45)` in /home/jack/privacy-filter/hook_policy.py; update `route_to_openclaw()` to delegate to `route_to_local_agent(OPENCLAW_DEFAULT, ...)` (preserve function for backward compat)
- [ ] T037 [US5] Wire `load_local_agent_config()` into /home/jack/privacy-filter/hook_runner.py: call once at startup, pass returned config to all `route_to_local_agent()` calls in prompt, tool_output, and pre_bash pipelines
- [ ] T038 [P] [US5] Add tests for `load_local_agent_config()` in /home/jack/privacy-filter/tests/test_hook_policy.py: file absent → OPENCLAW_DEFAULT with timeout=45; valid agent.json with custom command → custom LocalAgentConfig returned; malformed JSON → falls back to OPENCLAW_DEFAULT
- [ ] T039 [P] [US5] Add test for SC-008: agent.json pointing to `echo '{"summary":"ok"}'` — trigger handoff — confirm mock command invoked and OPENCLAW_DEFAULT not used in /home/jack/privacy-filter/tests/test_hook_policy.py

**Checkpoint**: SC-008 and SC-009 verified. US5 acceptance scenarios 1–4 verified.

---

## Phase 8: Polish & Cross-Cutting Concerns

**Purpose**: Artifact consistency, final validation, and end-to-end sign-off.

- [ ] T040 [P] Update `LocalAgentConfig` default timeout from 150 → 45 in /home/jack/privacy-filter/specs/002-privacy-hook-implementation/data-model.md and in the `OPENCLAW_DEFAULT` example in /home/jack/privacy-filter/specs/002-privacy-hook-implementation/contracts/local-agent.md
- [ ] T041 [P] Add `pre_bash` event format to /home/jack/privacy-filter/specs/002-privacy-hook-implementation/contracts/hook-protocol.md: input payload schema, exempt pass-through output, intercept [LOCAL EXEC] output, degraded [PRE-BASH DEGRADED] output
- [ ] T042 [P] Add pre_bash scenarios to /home/jack/privacy-filter/specs/002-privacy-hook-implementation/quickstart.md: risky command intercept, verification command exempt, degraded structural-block, degraded no-match pass-through
- [ ] T043 Run `grep -r "0.0.0.0" /home/jack/privacy-filter/` and confirm zero matches (SC-001) — any hit is a blocker
- [ ] T044 Run `pytest tests/ -v` in /home/jack/privacy-filter/ and confirm all tests pass with no regressions (SC-002)
- [ ] T045 Manually execute all quickstart.md scenarios against a running filter service and confirm expected outputs (SC-003 through SC-009)

**Checkpoint**: All success criteria SC-001 through SC-009 verified. Feature complete.

---

## Dependencies & Execution Order

### Phase Dependencies

```
Phase 1 (Setup)
  └── Phase 2 (Foundational / hook_models.py)
        └── Phase 3 (US1 — host binding + fail-closed)
              └── Phase 4 (US2 — policy decision contract)
                    └── Phase 5 (US3 — hook_runner.py + hook scripts)
                          └── Phase 6 (US4 — handoff + pre_bash)
                                └── Phase 7 (US5 — configurable agent)
                                      └── Phase 8 (Polish + validation)
```

### User Story Dependencies

- **US1 (P1)**: Requires Foundational (Phase 2) — fixes hook_policy.py functions that use the new models
- **US2 (P2)**: Requires US1 — builds on the corrected policy functions
- **US3 (P3)**: Requires US2 — hook_runner.py calls the corrected classify_* functions
- **US4 (P4)**: Requires US3 — wires handoff into the established hook_runner.py pipeline
- **US5 (P5)**: Requires US4 — load_local_agent_config() plugs into route_to_local_agent() established in US4

### Parallel Opportunities Within Phases

**Phase 2**: T002 + T003 in parallel → T004 → T005 + T006 + T007 in parallel → T008  
**Phase 3**: T009 + T010 + T011 + T012 all in parallel → T013  
**Phase 5**: T018 → T019 → T020 | T021 + T022 parallel after T018 | T023 after T018, T024 after T019, T025 after T020  
**Phase 6**: T026 + T027 in parallel → T028 | T029 parallel with T028 → T030 + T031 in parallel | T032 + T033 in parallel → T034  
**Phase 7**: T035 + T036 in parallel → T037 | T038 + T039 in parallel  
**Phase 8**: T040 + T041 + T042 + T043 in parallel → T044 → T045  

---

## Parallel Example: Phase 6 (US4)

```bash
# Start these two together immediately:
Task T026: "Implement route_to_local_agent() in hook_policy.py"
Task T027: "Implement shape_return_payload() in hook_policy.py"

# Once T026 + T027 done, start these in parallel:
Task T028: "Wire handoff into hook_runner.py prompt pipeline"
Task T029: "Implement pre_bash event pipeline in hook_runner.py"

# Once T029 done:
Task T030: "Create pii-filter-pre-bash.sh"       # parallel
Task T031: "Add pre_bash entry to settings.json" # parallel

# Tests — batch these:
Task T032: "Tests for route_to_local_agent()"   # parallel
Task T033: "Tests for shape_return_payload()"   # parallel
Task T034: "Tests for pre_bash pipeline"        # after T029
```

---

## Implementation Strategy

### MVP First (US1 + US2 — Constitution compliance)

1. Complete Phase 1: Setup (baseline)
2. Complete Phase 2: Foundational (hook_models.py)
3. Complete Phase 3: US1 (host binding + fail-closed)
4. Complete Phase 4: US2 (policy decision contract)
5. **STOP and VALIDATE**: `pytest tests/` passes; SC-001 verified; low-risk email routes to REDACT; high-risk secret routes to HANDOFF; no 0.0.0.0 anywhere
6. The filter service is constitution-compliant; ship this increment if needed

### Incremental Delivery

1. Phases 1–2 → Models ready; run `pytest tests/test_hook_models.py`
2. Phase 3 (US1) → Constitution violations fixed; run grep SC-001 check
3. Phase 4 (US2) → Policy engine correct; audit log has full FR6 fields
4. Phase 5 (US3) → Claude Code hooks wired; users see choice messages
5. Phase 6 (US4) → Handoff executes end-to-end; pre_bash intercepts risky commands
6. Phase 7 (US5) → Agent is configurable; custom agent.json tested
7. Phase 8 → Artifacts consistent; all quickstart scenarios validated

---

## Notes

- Tests are required by FR-013: a task is not complete until its tests pass
- `[P]` tasks touch different files or non-overlapping functions — safe to run concurrently
- Do not start a story phase before the prior phase checkpoint is cleared
- The pre_bash pipeline (T029) is the most complex single task — budget extra time
- `route_to_openclaw()` must be preserved or delegated, not deleted cold
- After T043, any 0.0.0.0 match is a hard blocker before T044
