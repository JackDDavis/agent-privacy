#!/home/jack/.venvs/shared-tools/bin/python
"""Copilot CLI preToolUse Bash hook — thin adapter delegating to pii_guard.

Skips # summarize commands (handled by local_summarize_hook.py).
Fail-open: if /filter is unreachable, the command runs normally.
"""
import json
import re
import sys

from pii_guard.classifier import has_high_risk_spans
from pii_guard.client import filter_text, TIMEOUT_FAST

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
    payload = json.load(sys.stdin)

    if _is_summarize_command(payload):
        return 0  # handled by local_summarize_hook.py

    command = _get_command(payload)
    if not command:
        return 0

    data = filter_text(command, timeout=TIMEOUT_FAST)
    if data is None:
        return 0  # filter unavailable — fail-open

    if has_high_risk_spans(data):
        print(json.dumps({
            "continue": False,
            "stopReason": (
                "[PII GUARD] Command contains sensitive content (secret or account number). "
                "Remove the sensitive value from the command and retry."
            ),
        }))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
