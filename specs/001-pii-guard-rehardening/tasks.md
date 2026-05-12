# Tasks: PII Guard Shared Library & Thin-Adapter Re-Architecture

**Input**: Design documents from `/specs/001-pii-guard-rehardening/`
**Prerequisites**: plan.md ✓, spec.md ✓, research.md ✓, data-model.md ✓, quickstart.md ✓

**Organization**: Tasks grouped by user story to enable independent implementation and testing.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no shared dependencies at the time of execution)
- **[Story]**: Which user story this task belongs to (US1–US6 maps to spec.md priorities)

---

## Phase 1: Setup (Package Scaffolding)

**Purpose**: Create the `pii_guard` package structure and register it as an editable install in the shared venv. All subsequent phases depend on this.

- [ ] T001 Create package directory at `/home/jack/agent-tools/pii-guard/pii_guard/__init__.py` (empty, marks package root)
- [ ] T002 Create `/home/jack/agent-tools/pii-guard/pyproject.toml` with `[project]` name=`pii-guard`, requires-python, and `[build-system]` using `setuptools`; no external dependencies beyond stdlib
- [ ] T003 Run `pip install -e /home/jack/agent-tools/pii-guard` using `/home/jack/.venvs/shared-tools/bin/pip` to register the editable install
- [ ] T004 Create test directory stubs: `/home/jack/agent-tools/pii-guard/tests/__init__.py` and `/home/jack/agent-tools/pii-guard/tests/conftest.py` (empty conftest)
- [ ] T005 Create `/home/jack/agent-tools/pii-guard/pytest.ini` with `[pytest]` markers for `unit` and `integration`; set `testpaths = tests`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Remote filter client, shim backward compatibility, and redaction helpers. Every user-story phase depends on this foundation being complete.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [ ] T006 Implement `/home/jack/agent-tools/pii-guard/pii_guard/client.py` — define `FILTER_URL`, `TIMEOUT_FAST = 3`, `TIMEOUT_OUTPUT = 10`, `MAX_SCAN_BYTES = 50_000`, and `filter_text(text, timeout) -> dict | None` using `requests`
- [ ] T007 Replace `/home/jack/.copilot/hooks/_filter_client.py` content with a thin re-export shim: `from pii_guard.client import *` / `from pii_guard.classifier import *` / `from pii_guard.redaction import *` / `from pii_guard.contracts import *` (leave a `# Temporary shim` comment)
- [ ] T008 Verify existing Copilot hook tests still pass after shim install: run `/home/jack/.venvs/shared-tools/bin/pytest /home/jack/.copilot/hooks/tests/ -v` and confirm zero failures

**Checkpoint**: Foundation ready — shared client available, backward-compat shim verified.

---

## Phase 3: User Story 2 — Risk Classification Core (Priority: P1) 🎯 MVP

**Goal**: `pii_guard.classifier` correctly classifies text into `High | Medium | Low | None`, with `High` always winning, using deterministic patterns before any network call.

**Independent Test**: `pytest tests/test_classifier.py -m unit -v` passes with zero failures using no network.

### Implementation for User Story 2

- [ ] T009 [US2] Define `RiskLevel` enum (`High`, `Medium`, `Low`, `None_`) and `classify(text, filter_result) -> RiskLevel` skeleton in `/home/jack/agent-tools/pii-guard/pii_guard/classifier.py`; include risk group constants (`_HIGH_RISK_GROUPS`, `_REDACTABLE_PII_GROUPS`, `_LOW_RISK_GROUPS`)
- [ ] T010 [US2] Add deterministic regex patterns to `classifier.py`: `_SSN_RE`, `_PHONE_RE`, `_EMAIL_RE`, `_ADDRESS_RE`, `_GIT_SHA_RE`; implement `has_ssn(text)`, `has_address(text)`
- [ ] T011 [US2] Add private-key and token-like pattern detection to `classifier.py`: `_PRIVATE_KEY_RE` (PEM header pattern), `_TOKEN_RE` (hex/base64 ≥32-char sequences); implement `has_private_key(text)`, `has_token_like(text)`
- [ ] T012 [US2] Add credential-bearing URL detection to `classifier.py`: `_CRED_URL_RE` matching authority credentials and sensitive query params (`token`, `api_key`, `secret`, `password`, `signature`, `access_token`, `refresh_token`, `code`, `auth`); implement `has_credential_url(text)`
- [ ] T013 [US2] Implement span-based helpers in `classifier.py`: `has_high_risk_spans(data)`, `has_redactable_pii(data, text)`, `has_low_risk_pii(data)`, `has_real_secrets(data)` (excludes 40-char git SHAs), `low_risk_words(data)`
- [ ] T014 [US2] Wire `classify()` to compose deterministic patterns + model spans with correct precedence: deterministic `High` beats model, `High > Medium > Low > None`; add `is_allow_prefix(text) -> bool` and `strip_allow_prefix(text) -> str` (prefix: `"1:"`)
- [ ] T015 [US2] Write `/home/jack/agent-tools/pii-guard/tests/test_classifier.py` covering: risk precedence (High beats Medium/Low), SSN deterministic detection, private key detection, plain URL passes (None), credential URL escalates to High, git SHA excluded from secrets, allow-prefix detection; mark all `@pytest.mark.unit`

**Checkpoint**: US2 fully functional — `pytest tests/test_classifier.py -m unit` passes.

---

## Phase 4: User Story 3 — CRUD-Aware Hook Policy (Priority: P2)

**Goal**: Hook events are classified into `Read | Write | Execute | Generate` before any scan is invoked. Generation and Write events never reach the PII guard. Agent-specific response contracts are provided.

**Independent Test**: `pytest tests/test_contracts.py -m unit -v` passes; verified via installed-hook test scenarios in Phase 9.

### Implementation for User Story 3

- [ ] T016 [US3] Add `CRUDClass` enum and `classify_crud(hook_event, tool_name) -> CRUDClass` to `/home/jack/agent-tools/pii-guard/pii_guard/classifier.py`; map events per research.md table (UserPromptSubmit→Read, PreToolUse Bash→Execute, PostToolUse Bash/Read→Execute/Read, PostToolUse Edit/Write→Write, agentStop→Generate)
- [ ] T017 [US3] Implement `/home/jack/agent-tools/pii-guard/pii_guard/contracts.py`: define `HandoffOutcome` enum (`model_transform`, `handoff_to_openclaw`), `route_handoff(risk_level, content_type) -> HandoffOutcome`
- [ ] T018 [US3] Add `build_codex_response(risk_level, *, data=None, text=None) -> dict` to `contracts.py`: block → `{"decision": "block", "reason": ...}`; low-risk non-blocking → `{"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": ...}}`; pre/post-tool block → `{"continue": False, "stopReason": ...}`
- [ ] T019 [US3] Add `build_claude_response(risk_level, *, data=None, text=None) -> dict` to `contracts.py`: same block/non-blocking pattern as Codex; low-risk uses `decision: block` with numbered choices; include allow-prefix instruction in low-risk stop reason
- [ ] T020 [US3] Add `build_copilot_response(risk_level, *, data=None, text=None) -> dict` to `contracts.py`: prompt block → `{"handled": True, "handledBy": "pii-guard", "responseContent": ...}`; pre/post-tool block → `{"continue": False, "stopReason": ...}`; include allow-prefix instruction in low-risk response
- [ ] T021 [US3] Write `/home/jack/agent-tools/pii-guard/tests/test_contracts.py` covering: Codex/Claude/Copilot block responses contain no raw content for High risk, low-risk Codex uses `additionalContext`, low-risk Claude/Copilot include `1:` bypass instruction, `route_handoff` returns correct `HandoffOutcome`; mark all `@pytest.mark.unit`

**Checkpoint**: CRUD classification and all three agent response builders tested.

---

## Phase 5: User Story 4 — Safe Operational Reads (Priority: P2)

**Goal**: Reads of trusted operational paths pass without PII-guard interruption. Secret files under trusted roots are still scanned.

**Independent Test**: Safe-location classification tested via `pytest tests/test_classifier.py -k safe_location -m unit`.

### Implementation for User Story 4

- [ ] T022 [US4] Implement `/home/jack/agent-tools/pii-guard/pii_guard/locations.py`: define `TRUSTED_ROOTS` list (`.codex/`, `.copilot/`, `.claude/`, `.openclaw/`, `.agents/`, `agent-tools/`, `docs/`, `.venvs/` all under `/home/jack/`), `SENSITIVE_FILE_PATTERNS` list (`.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `credentials`, `*.token`, etc.), `is_trusted_read(path) -> bool` (prefix match), `is_sensitive_file(path) -> bool`, `safe_location_result(path) -> dict`; use exact prefix matching to prevent path-traversal false positives
- [ ] T023 [US4] Add safe-location test cases to `/home/jack/agent-tools/pii-guard/tests/test_classifier.py`: `/home/jack/.codex/config.toml` → trusted, not sensitive → `should_scan=False`; `/home/jack/.codex/.env` → trusted but sensitive → `should_scan=True`; `/home/jack/projects/myapp/` → not trusted → `should_scan=True`; mark `@pytest.mark.unit`

**Checkpoint**: Safe-location logic tested; trusted paths skip network call.

---

## Phase 6: User Story 5 — Filter-Unavailable Fail-Closed Behavior (Priority: P2)

**Goal**: When the remote filter is unavailable, deterministic patterns determine risk. High-risk → block with no content. Low-risk → warn with no content. Raw content is never exposed on outage.

**Independent Test**: Mock filter as unavailable in `test_contracts.py`; assert no raw content in block/warn responses.

### Implementation for User Story 5

- [ ] T024 [US5] Add `build_warn_response(agent) -> dict` to `/home/jack/agent-tools/pii-guard/pii_guard/contracts.py`: returns agent-appropriate warn payload with no content field (`{"continue": False, "stopReason": "[PII GUARD: filter unavailable]"}` for tool hooks; handled response for Copilot prompt)
- [ ] T025 [US5] Add fail-closed tests to `/home/jack/agent-tools/pii-guard/tests/test_contracts.py`: filter unavailable + deterministic High patterns → response has no `output`/`redacted`/`responseContent` raw field; filter unavailable + no High patterns → `build_warn_response` used with no content; mark `@pytest.mark.unit`

**Checkpoint**: Fail-closed logic verified — no raw content escapes on filter outage.

---

## Phase 7: User Story 6 — Session Resume Bypass & Redaction (Priority: P3)

**Goal**: Session resume commands bypass prompt scanning. Redaction module provides deterministic fallback and placeholder repair.

**Independent Test**: `pytest tests/test_classifier.py -k session_resume -m unit` passes; redaction helpers tested via `test_classifier.py`.

### Implementation for User Story 6

- [ ] T026 [US6] Add `is_session_resume(text) -> bool` to `/home/jack/agent-tools/pii-guard/pii_guard/classifier.py` using case-insensitive regex for `resume session <id>` and `codex resume <id>`; add unit tests to `test_classifier.py`
- [ ] T027 [P] [US6] Implement `/home/jack/agent-tools/pii-guard/pii_guard/redaction.py`: `safe_redacted(filter_result, original, max_len=2000) -> str | None`, `heuristic_redacted(text) -> str` (phone/email/URL/address regex fallback), `repair_placeholder(text) -> str` (fix corrupted joins like `[PRIVATE_PHONE]2`), `_has_corrupted_placeholder(text) -> bool`
- [ ] T028 [P] [US6] Add redaction unit tests to `/home/jack/agent-tools/pii-guard/tests/test_classifier.py`: `safe_redacted` returns None when redacted equals original; `heuristic_redacted` replaces email/phone patterns; `repair_placeholder` fixes known corrupted tokens; mark `@pytest.mark.unit`

**Checkpoint**: All seven user story modules complete and unit-tested.

---

## Phase 8: User Story 1 — Adapter Migration (Thin Adapters) (Priority: P1)

**Goal**: All three agent hook directories contain only thin adapters importing from `pii_guard`. No PII logic in agent directories. Shim deleted.

**Independent Test**: `grep -r "copilot/hooks" /home/jack/agent-tools/pii-guard/pii_guard/` returns nothing; `grep -r "sys.path.insert" /home/jack/.codex/hooks/ /home/jack/.copilot/hooks/ /home/jack/.claude/hooks/` returns nothing.

### Implementation for User Story 1

- [ ] T029 [P] [US1] Rewrite `/home/jack/.codex/hooks/pii_prompt_hook.py` as thin adapter: `from pii_guard.classifier import classify_crud, classify, is_session_resume` + `from pii_guard.contracts import build_codex_response`; add session-resume bypass; remove `sys.path` manipulation
- [ ] T030 [P] [US1] Rewrite `/home/jack/.codex/hooks/pii_pre_bash_hook.py` as thin adapter: import from `pii_guard`; remove `sys.path` manipulation
- [ ] T031 [P] [US1] Rewrite `/home/jack/.codex/hooks/pii_post_bash_hook.py` as thin adapter: add CRUD gating via `classify_crud()`; add safe-location check via `safe_location_result()`; implement fail-closed via `build_warn_response()`; remove `sys.path` manipulation
- [ ] T032 [P] [US1] Rewrite `/home/jack/.copilot/hooks/pii_prompt_hook.py` as thin adapter: import from `pii_guard`; retain `1:` bypass via `is_allow_prefix()`; remove local copies of pattern logic
- [ ] T033 [P] [US1] Rewrite `/home/jack/.copilot/hooks/pii_pre_bash_hook.py` as thin adapter: import from `pii_guard`; remove `sys.path` manipulation
- [ ] T034 [P] [US1] Rewrite `/home/jack/.copilot/hooks/pii_post_bash_hook.py` as thin adapter: add CRUD gating + safe-location + fail-closed; remove local logic; import from `pii_guard`
- [ ] T035 [P] [US1] Rewrite `/home/jack/.copilot/hooks/pii_agent_stop_hook.py` as thin adapter: confirm `agentStop` classifies as `Generate` → no scan; import from `pii_guard`
- [ ] T036 [P] [US1] Rewrite `/home/jack/.claude/hooks/pii_prompt_hook.py` as thin adapter: import from `pii_guard`; add allow-prefix bypass via `is_allow_prefix()` + `strip_allow_prefix()`; add session-resume bypass via `is_session_resume()`; remove `sys.path` manipulation
- [ ] T037 [P] [US1] Rewrite `/home/jack/.claude/hooks/pii_pre_bash_hook.py` as thin adapter: import from `pii_guard`; remove `sys.path` manipulation
- [ ] T038 [US1] Rewrite `/home/jack/.claude/hooks/pii_post_bash_hook.py` as thin adapter: add CRUD gating using `tool_name` field (`Bash`/`Read`→scan, `Edit`/`Write`→skip); add safe-location + fail-closed; import from `pii_guard`; remove `sys.path` manipulation
- [ ] T039 [US1] Delete `/home/jack/.copilot/hooks/_filter_client.py` shim (confirm all three adapter sets pass imports without it first)
- [ ] T040 [US1] Verify SC-006: run `grep -r "copilot/hooks\|sys\.path" /home/jack/agent-tools/pii-guard/pii_guard/` — confirm zero matches

**Checkpoint**: All adapters thin; no shared logic in agent dirs; shim deleted.

---

## Phase 9: Polish & Installed Hook Tests

**Purpose**: Installed-hook integration tests for all three agents, final test suite validation, and quickstart verification.

- [ ] T041 [P] Write `/home/jack/agent-tools/pii-guard/tests/test_installed_claude_hooks.py` covering: clean prompt passes silently, session resume passes, prompt email → Medium, prompt name → Low, prompt secret → High, filter unavailable on prompt → fail-open (current behavior), pre-Bash token → High block, post-Bash email → redacted, post-Read trusted config path → passes, post-Edit → not scanned, filter unavailable post-tool → warn/block with no content; mark `@pytest.mark.unit`
- [ ] T042 [P] Write `/home/jack/agent-tools/pii-guard/tests/test_installed_codex_hooks.py` covering same scenario matrix as T041 adapted for Codex payload shapes and non-blocking low-risk flow; mark `@pytest.mark.unit`
- [ ] T043 [P] Update `/home/jack/agent-tools/pii-guard/tests/test_installed_copilot_hooks.py` — migrate existing tests from `/home/jack/.copilot/hooks/tests/` into shared test directory; add CRUD gating + safe-location + fail-closed scenarios; mark `@pytest.mark.unit`
- [ ] T044 Run full shared test suite: `/home/jack/.venvs/shared-tools/bin/pytest /home/jack/agent-tools/pii-guard/tests/ -m unit -v` — confirm zero failures (SC-001)
- [ ] T045 Run existing Copilot hook tests as regression check: `/home/jack/.venvs/shared-tools/bin/pytest /home/jack/.copilot/hooks/tests/ -v` — confirm zero failures (SC-002 partial)
- [ ] T046 Verify smoke test per quickstart.md: confirm `http://192.168.136.228:8005/health` responds and run `/home/jack/.venvs/shared-tools/bin/pytest /home/jack/agent-tools/pii-guard/tests/ -m integration -v` (optional, requires live filter); mark `@pytest.mark.integration`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup)**: No dependencies — start immediately
- **Phase 2 (Foundational)**: Depends on Phase 1 — BLOCKS all user story phases
- **Phase 3 (US2)**: Depends on Phase 2 — first user story, core classifier
- **Phase 4 (US3)**: Depends on Phase 3 (needs `RiskLevel`, `CRUDClass`)
- **Phase 5 (US4)**: Depends on Phase 2 — `locations.py` is independent of classifier
- **Phase 6 (US5)**: Depends on Phase 3 (deterministic patterns) + Phase 4 (`contracts.py`)
- **Phase 7 (US6)**: Depends on Phase 2 — `redaction.py` independent; `is_session_resume` needs classifier skeleton from Phase 3
- **Phase 8 (US1)**: Depends on Phases 3–7 all complete — adapters delegate to all modules
- **Phase 9 (Polish)**: Depends on Phase 8

### Parallelism Within Phases

- **Phase 1**: T001–T005 sequential (each builds on the previous)
- **Phase 3**: T009–T014 sequential (same file); T015 [test] parallel with T014
- **Phase 4**: T016 sequential (extends classifier.py); T017–T020 [P] after T016 (separate contracts.py additions); T021 [test] after T020
- **Phase 5**: T022–T023 sequential
- **Phase 7**: T027 and T028 [P] — `redaction.py` and its tests are independent of `is_session_resume`
- **Phase 8**: T029–T038 all [P] — separate files; T039 sequential after all pass; T040 sequential after T039
- **Phase 9**: T041–T043 all [P] — separate test files; T044–T046 sequential after

---

## Parallel Example: Phase 8 (Adapter Migration)

```
# All ten adapter rewrites can run in parallel (different files):
Task T029: /home/jack/.codex/hooks/pii_prompt_hook.py
Task T030: /home/jack/.codex/hooks/pii_pre_bash_hook.py
Task T031: /home/jack/.codex/hooks/pii_post_bash_hook.py
Task T032: /home/jack/.copilot/hooks/pii_prompt_hook.py
Task T033: /home/jack/.copilot/hooks/pii_pre_bash_hook.py
Task T034: /home/jack/.copilot/hooks/pii_post_bash_hook.py
Task T035: /home/jack/.copilot/hooks/pii_agent_stop_hook.py
Task T036: /home/jack/.claude/hooks/pii_prompt_hook.py
Task T037: /home/jack/.claude/hooks/pii_pre_bash_hook.py
Task T038: /home/jack/.claude/hooks/pii_post_bash_hook.py
# Then sequentially:
Task T039: Delete shim
Task T040: Verify grep check
```

---

## Implementation Strategy

### MVP First (User Story 2 — classifier core)

1. Complete Phase 1: Setup + editable install
2. Complete Phase 2: Foundational (client.py + shim)
3. Complete Phase 3: US2 (classifier.py + test_classifier.py)
4. **STOP and VALIDATE**: `pytest tests/test_classifier.py -m unit` — all pass
5. Existing Copilot hooks still work via shim

### Incremental Delivery

1. Phase 1–2 → package installable, backward-compat shim in place
2. Phase 3 → risk classification correct and tested (US2 ✓)
3. Phase 4 → CRUD gating + agent contracts tested (US3 ✓)
4. Phase 5 → safe-location logic tested (US4 ✓)
5. Phase 6 → fail-closed verified (US5 ✓)
6. Phase 7 → session resume + redaction tested (US6 ✓)
7. Phase 8 → all adapters migrated, shim deleted (US1 ✓)
8. Phase 9 → full integration test suite clean

---

## Notes

- `[P]` tasks touch different files — run them in parallel within the same phase
- Each phase checkpoint should be verified before starting the next phase
- The shim (T007) stays until ALL three adapter sets pass (T039 comes last in Phase 8)
- Copilot hook tests in `/home/jack/.copilot/hooks/tests/` remain runnable throughout migration (shim keeps them green)
- The `1:` allow-prefix bypass wires into **Copilot and Claude adapters only** (T032, T036) — Codex adapter uses non-blocking `additionalContext` flow
- Claude `PostToolUse` (T038) is the most complex adapter: must gate on `tool_name` field to skip Edit/Write results
