#!/usr/bin/env python3
"""Copilot CLI preToolUse Bash hook — delegates to privacy_router.hook_runner.

Skips # summarize commands (handled by local_summarize_hook.py).
"""
import json
import re
import sys
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent.parent
if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))

from privacy_router.hook_runner import handle_pre_bash  # noqa: E402

_SUMMARIZE_RE = re.compile(r"#\s*summarize\b", re.IGNORECASE)


def _get_command(payload: dict) -> str:
    tool_input = payload.get("tool_input") or payload.get("toolArgs") or {}
    if isinstance(tool_input, dict):
        return tool_input.get("command", "")
    return str(tool_input)


def _is_summarize_command(payload: dict) -> bool:
    command = _get_command(payload)
    return bool(command and _SUMMARIZE_RE.search(command))


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0

    if _is_summarize_command(payload):
        return 0

    try:
        result = handle_pre_bash(payload)
    except Exception:
        result = {
            "continue": False,
            "stopReason": "[PII GUARD] Internal error -- blocked for safety.",
        }

    if result:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
