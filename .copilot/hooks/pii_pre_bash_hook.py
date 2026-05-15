#!/usr/bin/env python3
"""Copilot CLI preToolUse Bash hook — delegates to privacy_router.hook_runner.

Skips # summarize commands (handled by local_summarize_hook.py).
"""
import json
import os
import re
import sys
from pathlib import Path

HOME_DIR = Path.home()
REPO_DIR = Path(os.environ.get("PRIVACY_FILTER_REPO", HOME_DIR / "privacy-filter")).resolve()
VENV_PYTHON = REPO_DIR / ".venv" / "bin" / "python"
if VENV_PYTHON.exists() and Path(sys.executable) != VENV_PYTHON:
    os.execv(str(VENV_PYTHON), [str(VENV_PYTHON), __file__, *sys.argv[1:]])

if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))

try:
    from privacy_router.hook_runner import handle_pre_bash  # noqa: E402
except Exception:  # pragma: no cover - import failure path is exercised by installed hooks
    handle_pre_bash = None

_SUMMARIZE_RE = re.compile(r"#\s*summarize\b", re.IGNORECASE)


def _get_command(payload: dict) -> str:
    tool_input = payload.get("tool_input") or payload.get("toolArgs") or {}
    if isinstance(tool_input, dict):
        return tool_input.get("command", "")
    return str(tool_input)


def _is_summarize_command(payload: dict) -> bool:
    command = _get_command(payload)
    return bool(command and _SUMMARIZE_RE.search(command))


def _to_copilot_pre_tool_response(result: dict) -> dict:
    if result.get("decision") == "block":
        return {
            "permissionDecision": "deny",
            "permissionDecisionReason": result.get("reason", "[PII GUARD] Command blocked."),
        }
    return result


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0

    if _is_summarize_command(payload):
        return 0

    try:
        if handle_pre_bash is None:
            raise RuntimeError("privacy_router unavailable")
        result = handle_pre_bash(payload)
    except Exception:
        result = {
            "permissionDecision": "deny",
            "permissionDecisionReason": "[PII GUARD] Internal error -- blocked for safety.",
        }

    if result:
        print(json.dumps(_to_copilot_pre_tool_response(result)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
