# Quickstart: PII Guard Re-Hardening

**Branch**: `001-pii-guard-rehardening` | **Date**: 2026-05-12

## Overview

This feature creates `/home/jack/agent-tools/pii-guard/pii_guard/` as the single shared PII logic
package for all three agent hook environments (Codex, Claude, Copilot). After this work, each
agent's hook directory contains only thin adapter scripts.

## Prerequisites

- WSL Ubuntu, Python 3.11 available at `/home/jack/.venvs/shared-tools/bin/python`
- `pytest` and `requests` already installed in the shared venv
- Remote filter service at `http://192.168.136.228:8005` (optional for unit tests; required for integration tests)

## Running Tests

```bash
# All shared unit tests (no network required)
/home/jack/.venvs/shared-tools/bin/pytest /home/jack/agent-tools/pii-guard/tests/ -m unit -v

# All tests including installed-hook tests
/home/jack/.venvs/shared-tools/bin/pytest /home/jack/agent-tools/pii-guard/tests/ -v

# Existing Copilot hook tests (should still pass after shim is in place)
/home/jack/.venvs/shared-tools/bin/pytest /home/jack/.copilot/hooks/tests/ -v
```

## Migration Sequence

1. Create `pii_guard/` package with all five modules.
2. Write and pass shared unit tests (`test_classifier.py`, `test_contracts.py`).
3. Replace `_filter_client.py` in `.copilot/hooks/` with a thin re-export shim from `pii_guard`.
4. Verify existing Copilot tests still pass with the shim.
5. Update `.codex/hooks/` adapters to import from `pii_guard` directly.
6. Update `.copilot/hooks/` adapters to import from `pii_guard` directly.
7. Update `.claude/hooks/` adapters to import from `pii_guard` directly.
8. Write and pass installed-hook tests for all three agents.
9. Delete `_filter_client.py` shim.
10. Verify all tests pass end-to-end.

## Verifying the Package Import

```bash
/home/jack/.venvs/shared-tools/bin/python -c "
from pii_guard.classifier import classify, classify_crud
from pii_guard.locations import safe_location_result
from pii_guard.redaction import heuristic_redacted
from pii_guard.contracts import build_codex_response, build_claude_response, build_copilot_response
print('pii_guard OK')
"
```

## Verifying No Cross-Agent Imports

After migration, confirm zero imports of `.copilot/hooks` from the shared package:

```bash
grep -r "copilot/hooks" /home/jack/agent-tools/pii-guard/pii_guard/ && echo "FAIL" || echo "PASS"
```

## Smoke Test (requires live filter service)

```bash
curl http://192.168.136.228:8005/health
# Expected: {"status": "ok"} or similar

/home/jack/.venvs/shared-tools/bin/pytest /home/jack/agent-tools/pii-guard/tests/ -m integration -v
```

## Key File Locations After Migration

| Purpose | Path |
|---------|------|
| Shared package | `/home/jack/agent-tools/pii-guard/pii_guard/` |
| Shared tests | `/home/jack/agent-tools/pii-guard/tests/` |
| Copilot shim (temporary) | `/home/jack/.copilot/hooks/_filter_client.py` |
| Codex adapter hooks | `/home/jack/.codex/hooks/*.py` |
| Copilot adapter hooks | `/home/jack/.copilot/hooks/*.py` |
| Claude adapter hooks | `/home/jack/.claude/hooks/*.py` |
| Shared venv | `/home/jack/.venvs/shared-tools/` |
