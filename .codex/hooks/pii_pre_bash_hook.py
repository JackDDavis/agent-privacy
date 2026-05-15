#!/usr/bin/env python3
"""Codex PreToolUse Bash hook — delegates to privacy_router.hook_runner.

The primary pipeline is privacy_router which handles structural matching,
compound commands, CRUD gating, and NLP-based PII scanning via the
remote inference server.
"""
import json
import os
import sys
import traceback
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
    _IMPORT_ERROR = None
except Exception as exc:  # pragma: no cover - import failure path is exercised by installed hooks
    handle_pre_bash = None
    _IMPORT_ERROR = exc


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0

    try:
        if handle_pre_bash is None:
            raise RuntimeError(f"privacy_router unavailable: {_IMPORT_ERROR!r}; executable={sys.executable}")
        result = handle_pre_bash(payload)
    except Exception:
        try:
            Path("/tmp/pii-pre-bash-hook-error.log").write_text(traceback.format_exc(), encoding="utf-8")
        except Exception:
            pass
        return 0

    if result:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
