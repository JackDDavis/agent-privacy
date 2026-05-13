#!/home/jack/.venvs/shared-tools/bin/python
"""Copilot CLI preToolUse Bash hook — thin adapter delegating to pii_guard.

Skips # summarize commands (handled by local_summarize_hook.py).
Fail-open: if /filter is unreachable, the command runs normally.
"""
import json
import os
import re
import sys
import time

from pii_guard.classifier import has_high_risk_spans
from pii_guard.client import filter_text, TIMEOUT_FAST
from pii_guard.hook_runtime import (
    emit_audit,
    resolve_decision_id,
    scan_bash_command_for_secrets,
)

AGENT = "copilot"

_SUMMARIZE_RE = re.compile(r"#\s*summarize\b", re.IGNORECASE)


def _is_summarize_command(payload: dict) -> bool:
    tool_input = payload.get("tool_input", {})
    command = tool_input.get("command", "") if isinstance(tool_input, dict) else str(tool_input or "")
    return bool(command and _SUMMARIZE_RE.search(command))


def _get_command(payload: dict) -> str:
    tool_input = payload.get("tool_input") or payload.get("toolArgs") or {}
    if isinstance(tool_input, dict):
        return tool_input.get("command", "")
    return str(tool_input)


def main() -> int:
    t0 = time.perf_counter()
    payload = json.load(sys.stdin)
    tool_name = payload.get("toolName") or payload.get("tool_name") or "Bash"
    decision_id = resolve_decision_id(os.getppid())

    if _is_summarize_command(payload):
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="pre_bash",
                   content=_get_command(payload), t0=t0, tool_name=tool_name,
                   matched_policy="summarize_delegated")
        return 0  # handled by local_summarize_hook.py

    command = _get_command(payload)
    if not command:
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="pre_bash",
                   content="", t0=t0, tool_name=tool_name, matched_policy="empty")
        return 0

    blocked, sec_scanners = scan_bash_command_for_secrets(command)
    if blocked:
        reason = (
            "[PII GUARD] Command appears to contain a credential. "
            "Remove the value and retry."
        )
        print(json.dumps({"continue": False, "stopReason": reason}))
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="pre_bash",
                   content=command, t0=t0, tool_name=tool_name,
                   risk_level="High", action="block",
                   matched_policy="secrets", reason=reason,
                   scanners=sec_scanners)
        return 0

    data = filter_text(command, timeout=TIMEOUT_FAST)
    if data is None:
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="pre_bash",
                   content=command, t0=t0, tool_name=tool_name,
                   action="allow", matched_policy="degraded",
                   reason="filter unavailable", degraded=True)
        return 0  # filter unavailable — fail-open

    if has_high_risk_spans(data):
        reason = (
            "[PII GUARD] Command contains sensitive content (secret or account number). "
            "Remove the sensitive value from the command and retry."
        )
        print(json.dumps({"continue": False, "stopReason": reason}))
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="pre_bash",
                   content=command, t0=t0, tool_name=tool_name,
                   risk_level="High", action="block",
                   matched_policy="pii:high", reason=reason)
        return 0

    emit_audit(decision_id=decision_id, agent=AGENT, hook_event="pre_bash",
               content=command, t0=t0, tool_name=tool_name,
               action="allow", matched_policy="clean")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
