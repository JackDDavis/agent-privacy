#!/home/jack/.venvs/shared-tools/bin/python
"""Codex PreToolUse Bash hook — thin adapter delegating to pii_guard."""
import json
import os
import shlex
import sys
import time
from pathlib import Path

PII_GUARD_ROOT = Path("/home/jack/privacy-filter/agent-tools/pii-guard")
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
    from pii_guard.hook_runtime import (
        emit_audit,
        resolve_decision_id,
        scan_bash_command_for_secrets,
    )
except Exception:
    build_codex_response = None

AGENT = "codex"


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
    path = _extract_read_path(command)
    if not path:
        return False
    loc = safe_location_result(path)
    return bool(loc["is_trusted_root"] and not loc["is_sensitive_file"])


def _has_deterministic_high(command: str) -> bool:
    return has_ssn(command) or has_private_key(command) or has_credential_url(command)


def main() -> int:
    if build_codex_response is None:
        return 0

    t0 = time.perf_counter()
    try:
        payload = json.load(sys.stdin)
        command = _get_command(payload)
        tool_name = payload.get("tool_name") or payload.get("toolName") or "shell"
        decision_id = resolve_decision_id(os.getppid())

        if not command:
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="pre_bash",
                       content="", t0=t0, tool_name=tool_name, matched_policy="empty")
            return 0

        if _trusted_operational_read(command) and not _has_deterministic_high(command):
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="pre_bash",
                       content=command, t0=t0, tool_name=tool_name,
                       matched_policy="trusted_local_read")
            return 0

        # Credential check on the command string.
        blocked, sec_scanners = scan_bash_command_for_secrets(command)
        if blocked:
            reason = (
                "[PII GUARD] Command appears to contain a credential. "
                "Remove the value and retry."
            )
            resp = build_codex_response(RiskLevel.High, hook_type="tool")
            if resp:
                resp["reason"] = reason
                print(json.dumps(resp))
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="pre_bash",
                       content=command, t0=t0, tool_name=tool_name,
                       risk_level="High", action="block",
                       matched_policy="secrets", reason=reason,
                       scanners=sec_scanners)
            return 0

        if _has_deterministic_high(command):
            resp = build_codex_response(RiskLevel.High, hook_type="tool")
            if resp:
                print(json.dumps(resp))
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="pre_bash",
                       content=command, t0=t0, tool_name=tool_name,
                       risk_level="High", action="block",
                       matched_policy="pii:high")
            return 0

        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="pre_bash",
                   content=command, t0=t0, tool_name=tool_name,
                   action="allow", matched_policy="clean")
    except Exception:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
