# Ralph Loop: Privacy Router False Positive Reduction

## Mission
Iteratively improve Privacy Router (Privacy Filter) by:
1. **Identifying false positives** in existing tests and manual validation
2. **Creating comprehensive new tests** that catch edge cases
3. **Fixing the code** to reduce false positive blocks
4. **Validating improvements** with tests passing

## How to Resume
To restart this Ralph loop, use this prompt with any agent:

```
Continue the Ralph loop for Privacy Router false positive reduction.
Read the loop state from the SQL session store and the Ralph loop prompt at:
/home/jack/.copilot/session-state/fff1ef4e-dd41-4b6a-9e6c-29face315f06/ralph_loop_prompt.md

Current state: 613 tests passing (200 original + 413 new).
19+ false positives fixed in code across 19 iterations.
Next areas to explore:
1. End-to-end integration tests with real NER model responses (needs jdNorth)
2. Hook adapter tests (Claude, Codex, Copilot adapters — thin wrappers)
3. Performance regression tests for pattern matching at scale
4. Stress tests with large content payloads
5. Test the prompt injection detection path (jdNorth endpoint)
6. Bounded-read path heuristics for sensitive directories (tenant, legal, medical)
7. URL-aware curl query parameter vs header detection refinement
8. Audit log rotation and size limit tests
```

## Loop Structure

### Each Iteration:
1. **ANALYZE**: Review existing tests, identify gap areas
2. **CREATE**: Write new test cases for edge cases and common false positives
3. **RUN**: Execute full test suite
4. **REVIEW**: Identify test failures (false positives in code)
5. **FIX**: Update code to handle edge cases properly
6. **VALIDATE**: Tests pass, improvements documented

### Key Files:
- `privacy_router/hook_policy.py` — Main policy logic
- `privacy_router/hook_models.py` — Data models
- `privacy_router/handoff_router.py` — Handoff routing
- `privacy_router/hook_runner.py` — Claude Code hook entry point
- `tests/test_hook_policy.py` — Core policy tests
- `tests/test_handoff_router.py` — Handoff tests
- `tests/test_hook_runner.py` — Hook runner tests
- `tests/test_false_positives.py` — Basic false positive tests (25 tests)
- `tests/test_advanced_false_positives.py` — Advanced false positive tests (21 tests)
- `tests/test_structural_false_positives.py` — Structural pattern tests (37 tests)
- `tests/test_secret_search_false_positives.py` — Secret search tests (18 tests)
- `tests/test_crud_and_edge_cases.py` — CRUD classification tests (57 tests)
- `tests/test_tool_output_false_positives.py` — Tool output integration (15 tests)
- `tests/test_prompt_false_positives.py` — Prompt pipeline integration (15 tests)
- `tests/test_bounded_read_policy.py` — Bounded read policy tests (22 tests)

## Completed Iterations

### Iteration 1: Baseline + Basic False Positives
- Established 74-test baseline
- Created 25 basic false positive tests
- Areas: paths, URLs, package output, JSON fields, shell syntax, dates

### Iteration 2: Bounded Read Fix
- **FIX**: classify_bash_policy bounded reads with LOW-risk entities → REDACT instead of HANDOFF
- HIGH-risk entities in bounded reads still correctly HANDOFF

### Iteration 3: Structural Pattern Fix
- **FIX**: 5 false positives in _structural_risky_match regex patterns
  - cat .env.example → no longer blocked (template file)
  - cat .env.local.example → no longer blocked
  - curl API endpoints with token/api_key in path → no longer blocked
  - rg detect-secrets → no longer blocked (tool config, not secret hunting)
  - curl terminal path segments still correctly blocked

### Iteration 4: Secret Search Fix
- **FIX**: _is_secret_search substring matching → compiled regex with word boundaries
- Prevents false positives: secretsmanager, detect-secrets, token_count, tokenize, password_hash

### Iterations 5-8: Comprehensive Test Coverage
- CRUD classification, metadata command, structural edge cases
- Tool output integration (metadata skip, trusted paths, response parsing)
- Prompt pipeline integration (prefix handling, resume skip, degraded mode)
- Bounded read policy interactions (LOW/HIGH risk, rg overlap, trusted paths)

## False Positives Fixed (7 total):
1. Bounded reads with LOW-risk entities (email, person) → now REDACT not HANDOFF
2. cat .env.example → template files no longer blocked
3. cat .env.local.example → template files no longer blocked
4. curl /api/token/refresh → API endpoints no longer blocked
5. curl /api_key/validate → API endpoints no longer blocked
6. rg detect-secrets → tool config search no longer blocked
7. _is_secret_search: compound words (secretsmanager, token_count, etc.) no longer flagged

## Test Count Progress:
- Baseline: 74 tests (200 with hook_runner)
- After iteration 8: 390 tests (+190 new tests)

## Non-Destructive Changes:
- Only modified test files and code logic
- All existing tests remain passing
- No infrastructure changes
- Graceful jdNorth failures handled (not tested in this loop — skip if unreachable)

