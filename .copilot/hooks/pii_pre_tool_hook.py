#!/home/jack/privacy-filter/.venv/bin/python
"""Copilot CLI preToolUse hook — denies tool use when PII was found in the prompt.

Works in tandem with pii_prompt_hook.py (userPromptSubmitted).
That hook scans the prompt and writes a PII finding to a temp file.
This hook reads it and returns permissionDecision: "deny" so the agent
sees the PII warning instead of executing the tool.

The flag file is consumed (deleted) on first read so subsequent tools
in the same turn are not re-blocked.
"""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

try:
    from pii_guard.audit import resolve_decision_id  # noqa: F401  side-effect: ensures token still resolvable
except Exception:
    resolve_decision_id = None

_PENDING_DIR = Path(tempfile.gettempdir()) / "copilot_pii_pending"
_FLAG = _PENDING_DIR / "pii_finding.json"
_LOG = _PENDING_DIR / "hook_debug.log"


def _log(msg: str) -> None:
    try:
        _PENDING_DIR.mkdir(exist_ok=True)
        with open(_LOG, "a") as f:
            f.write(f"{msg}\n")
    except Exception:
        pass


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        tool = payload.get("toolName", "?")
        # Best-effort: keep the turn correlation token warm so post_bash
        # still observes the same decision_id even if a long gap elapses.
        if resolve_decision_id is not None:
            try:
                resolve_decision_id(os.getppid())
            except Exception:
                pass
        _log(f"[preToolUse] fired for tool={tool}, flag exists={_FLAG.exists()}")
        if not _FLAG.exists():
            return 0

        # TTL guard: discard flags older than 30 seconds to prevent stale
        # flags from a previous turn blocking the current one.
        try:
            age = time.time() - _FLAG.stat().st_mtime
            if age > 30:
                _log(f"[preToolUse] discarding stale flag (age={age:.1f}s)")
                _FLAG.unlink(missing_ok=True)
                return 0
        except Exception:
            pass

        finding = json.loads(_FLAG.read_text())
        _FLAG.unlink(missing_ok=True)

        reason = finding.get("reason", "PII detected — please rephrase your request.")
        _log(f"[preToolUse] denying tool={tool} tier={finding.get('tier')}")
        print(json.dumps({
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }))
    except Exception as e:
        _log(f"[preToolUse] ERROR: {e}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
