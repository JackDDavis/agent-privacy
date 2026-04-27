#!/usr/bin/env python3
"""Codex PostToolUse hook — delegates to hook_runner pipeline.

Install: symlink or copy to ~/.codex/hooks/ and register in ~/.codex/hooks.json
"""
import json
import sys
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent.parent
if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))

from hook_runner import handle_tool_output  # noqa: E402


def main() -> int:
    payload = json.load(sys.stdin)
    try:
        result = handle_tool_output(payload)
    except Exception:
        result = {"continue": False, "stopReason": "[PII GUARD] Internal error -- blocked for safety."}
    if result:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
