#!/home/jack/.venvs/shared-tools/bin/python
"""Claude PostToolUse hook — thin adapter with CRUD gating on tool_name field.

Claude PostToolUse fires on Bash, Read, Edit, and Write:
  Bash/Read → scan (Execute/Read CRUD class)
  Edit/Write → skip (Write CRUD class)

Fail-closed: filter unavailable → no raw content in response.
"""
import json
import sys

from pii_guard.classifier import (
    classify_crud, CRUDClass,
    has_ssn, has_private_key, has_credential_url, has_real_secrets,
)
from pii_guard.client import filter_text, TIMEOUT_OUTPUT, MAX_SCAN_BYTES
from pii_guard.locations import safe_location_result
from pii_guard.contracts import build_warn_response, build_block_response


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
    payload = json.load(sys.stdin)

    # CRUD gating: gate on tool_name to skip Edit/Write
    tool_name = payload.get("tool_name") or payload.get("toolName") or ""
    crud = classify_crud("PostToolUse", tool_name)
    if crud in (CRUDClass.Write, CRUDClass.Generate):
        return 0

    output = _extract_output(payload)
    if not output:
        return 0

    # Safe-location check
    path = _extract_path(payload)
    if path:
        loc = safe_location_result(path)
        if not loc["should_scan"]:
            return 0

    # Deterministic high-risk pre-check
    has_deterministic_high = has_ssn(output) or has_private_key(output) or has_credential_url(output)

    data = filter_text(output[:MAX_SCAN_BYTES], timeout=TIMEOUT_OUTPUT)
    if data is None:
        # Fail-closed: no raw content
        if has_deterministic_high:
            print(json.dumps(build_block_response("claude")))
        else:
            print(json.dumps(build_warn_response("claude")))
        return 0

    if data.get("changed") and has_real_secrets(data):
        redacted = data.get("redacted", output)
        suffix = "\n\n[PII GUARD: truncated content beyond 50KB was not scanned]" \
            if len(output) > MAX_SCAN_BYTES else ""
        print(json.dumps({
            "continue": False,
            "stopReason": "[PII GUARD: sensitive content redacted]\n\n" + redacted + suffix,
        }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
