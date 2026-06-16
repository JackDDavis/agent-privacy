#!/usr/bin/env python3
"""Codex PostToolUse hook.

Delegates to the shared hook_runner pipeline.
"""

import json
import os
import sys
from pathlib import Path

_env_repo_dir = os.environ.get("PRIVACY_ROUTER_DIR")
REPO_DIR = Path(_env_repo_dir) if _env_repo_dir else Path(__file__).resolve().parent.parent.parent
if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))

from privacy_router.hook_runner import handle_tool_output  # noqa: E402


def main() -> int:
    payload = json.load(sys.stdin)
    try:
        result = handle_tool_output(payload, agent="codex")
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
