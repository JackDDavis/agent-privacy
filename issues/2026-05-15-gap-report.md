---
status: done
type: gap-report
generated: 2026-05-15
completed: 2026-05-15
agent: codex
---

## False Positives (over-blocking)
- [x] Pattern: None found in the latest 50 audit entries or latest agent histories that is not already covered by the resolved 2026-05-14 command-coverage issue.
  File: N/A
  Fix: N/A

## False Negatives (under-blocking)
- [x] Pattern: Prompt hooks allow prompts when `filter_text()` returns `None` / NLP filter is unavailable after only deterministic secret and SSN checks. Latest audit entries show repeated `hook_event=prompt`, `matched_policy=degraded`, `action=allow`, `degraded=true`, so phone/email/address/name-only prompts can pass unscanned during filter outages.
  File: .codex/hooks/pii_prompt_hook.py, .claude/hooks/pii_prompt_hook.py, .copilot/hooks/pii_prompt_hook.py
  Fix: Fail closed or return the agent-specific no-content degraded prompt response when `filter_text()` is unavailable; keep deterministic secret/SSN pre-checks but do not silently allow unscanned prompt text.

## Missing Test Coverage
- [x] Add cross-agent prompt-hook tests asserting `filter_text() is None` does not silently pass prompts through for Codex, Claude, or Copilot.
- [x] Update the Copilot prompt-hook test that currently expects `test_passthrough_filter_unreachable` fail-open behavior.
- [x] Add an audit regression test asserting degraded prompt decisions are not logged as `action=allow` with `matched_policy=degraded`.
