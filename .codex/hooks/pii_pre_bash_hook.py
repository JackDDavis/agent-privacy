#!/home/jack/.venvs/shared-tools/bin/python
"""Codex PreToolUse Bash hook — thin adapter delegating to pii_guard."""
import json
import shlex
import sys
from pathlib import Path

PII_GUARD_ROOT = Path("/home/jack/agent-tools/pii-guard")
if str(PII_GUARD_ROOT) not in sys.path:
    sys.path.insert(0, str(PII_GUARD_ROOT))

try:
    from pii_guard.classifier import (
        RiskLevel,
        has_credential_url,
        has_private_key,
        has_ssn,
    )
    from pii_guard.contracts import build_codex_response
    from pii_guard.locations import safe_location_result
except Exception:
    RiskLevel = None
    build_codex_response = None
    has_credential_url = None
    has_private_key = None
    has_ssn = None
    safe_location_result = None


def _get_command(payload: dict) -> str:
    tool_input = payload.get("tool_input") or {}
    if isinstance(tool_input, dict):
        return tool_input.get("command", "")
    return str(tool_input)


def _extract_read_path(command: str) -> str | None:
    try:
        parts = shlex.split(command)
    except ValueError:
        return None

    if not parts:
        return None
    if parts[0] == "rtk" and len(parts) > 1:
        parts = parts[1:]

    if not parts or parts[0] not in {"cat", "head", "tail", "sed", "grep", "rg"}:
        return None

    for part in reversed(parts[1:]):
        if part.startswith("-"):
            continue
        if part.startswith(("/", "~")) or ":" in part:
            return part
    return None


def _trusted_operational_read(command: str) -> bool:
    if safe_location_result is None:
        return False
    path = _extract_read_path(command)
    if not path:
        return False
    loc = safe_location_result(path)
    return bool(loc["is_trusted_root"] and not loc["is_sensitive_file"])


def _has_deterministic_high(command: str) -> bool:
    if not all((has_ssn, has_private_key, has_credential_url)):
        return False
    return (
        has_ssn(command)
        or has_private_key(command)
        or has_credential_url(command)
    )


def main() -> int:
    if build_codex_response is None:
        return 0

    try:
        payload = json.load(sys.stdin)
        command = _get_command(payload)
        if not command:
            return 0

        if _trusted_operational_read(command) and not _has_deterministic_high(command):
            return 0

        if _has_deterministic_high(command):
            resp = build_codex_response(RiskLevel.High, hook_type="tool")
            if resp:
                print(json.dumps(resp))
            return 0

        # PostToolUse scans command output. PreToolUse only blocks deterministic
        # high-risk literals to avoid model false positives on shell syntax.
    except Exception:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
