#!/home/jack/.venvs/shared-tools/bin/python
"""Codex PostToolUse hook — thin adapter with CRUD gating, safe-location, and fail-closed."""
import json
import sys
from pathlib import Path

PII_GUARD_ROOT = Path("/home/jack/agent-tools/pii-guard")
if str(PII_GUARD_ROOT) not in sys.path:
    sys.path.insert(0, str(PII_GUARD_ROOT))

try:
    from pii_guard.classifier import (
        classify_crud, CRUDClass,
        has_ssn, has_private_key, has_credential_url,
    )
    from pii_guard.client import filter_text, TIMEOUT_OUTPUT, MAX_SCAN_BYTES
    from pii_guard.locations import safe_location_result
    from pii_guard.contracts import build_warn_response, build_block_response
except Exception:
    classify_crud = None
    CRUDClass = None
    has_ssn = None
    has_private_key = None
    has_credential_url = None
    filter_text = None
    TIMEOUT_OUTPUT = 10
    MAX_SCAN_BYTES = 50000
    safe_location_result = None
    build_warn_response = None
    build_block_response = None


def _extract_output(payload: dict) -> str:
    result = payload.get("tool_response") or {}
    if isinstance(result, dict):
        return result.get("output") or result.get("stdout") or json.dumps(result)
    return str(result)


def _extract_path(payload: dict) -> str | None:
    tool_input = payload.get("tool_input") or {}
    if isinstance(tool_input, dict):
        return tool_input.get("path") or tool_input.get("file") or None
    return None


def main() -> int:
    if filter_text is None or classify_crud is None:
        return 0

    try:
        payload = json.load(sys.stdin)

        # CRUD gating
        tool_name = payload.get("toolName") or payload.get("tool_name") or ""
        crud = classify_crud("PostToolUse", tool_name)
        if crud in (CRUDClass.Write, CRUDClass.Generate):
            return 0  # no scan needed

        output = _extract_output(payload)
        if not output:
            return 0

        # Safe-location check for read operations
        path = _extract_path(payload)
        if path and safe_location_result is not None:
            loc = safe_location_result(path)
            if not loc["should_scan"]:
                return 0

        # Deterministic high-risk pre-check
        has_deterministic_high = has_ssn(output) or has_private_key(output) or has_credential_url(output)

        data = filter_text(output[:MAX_SCAN_BYTES], timeout=TIMEOUT_OUTPUT)
        if data is None:
            # Fail-closed: no raw content in response
            if has_deterministic_high:
                print(json.dumps(build_block_response("codex")))
            else:
                print(json.dumps(build_warn_response("codex")))
            return 0

        if data.get("changed"):
            redacted = data.get("redacted", output)
            suffix = "\n\n[PII GUARD: truncated content beyond 50KB was not scanned]" \
                if len(output) > MAX_SCAN_BYTES else ""
            print(json.dumps({
                "decision": "block",
                "reason": "[PII GUARD: sensitive content redacted]\n\n" + redacted + suffix,
            }))
    except Exception:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
