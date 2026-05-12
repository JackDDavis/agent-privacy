#!/home/jack/.venvs/shared-tools/bin/python
"""Claude PreToolUse Bash hook — thin adapter delegating to pii_guard."""
import json
import sys

from pii_guard.classifier import has_high_risk_spans
from pii_guard.client import filter_text, TIMEOUT_FAST


def _get_command(payload: dict) -> str:
    tool_input = payload.get("tool_input") or {}
    if isinstance(tool_input, dict):
        return tool_input.get("command", "")
    return str(tool_input)


def main() -> int:
    payload = json.load(sys.stdin)
    command = _get_command(payload)
    if not command:
        return 0

    data = filter_text(command, timeout=TIMEOUT_FAST)
    if data is None:
        return 0  # fail-open

    if has_high_risk_spans(data):
        print(json.dumps({
            "continue": False,
            "stopReason": (
                "[PII GUARD] Command contains sensitive content (secret or account number). "
                "Remove the sensitive value and retry."
            ),
        }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
