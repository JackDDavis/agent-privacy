#!/usr/bin/env python3
"""Codex PreToolUse Bash hook — delegates to privacy_router.hook_runner.

The primary pipeline is privacy_router which handles structural matching,
compound commands, CRUD gating, and NLP-based PII scanning via the
remote inference server.
"""
import json
import os
import sys
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent.parent
if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))

from privacy_router.hook_runner import handle_pre_bash  # noqa: E402


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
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
