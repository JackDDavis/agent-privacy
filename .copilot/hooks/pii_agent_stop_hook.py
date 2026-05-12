#!/home/jack/.venvs/shared-tools/bin/python
"""Copilot CLI agentStop hook — thin adapter. agentStop is Generate → no scan.

Still handles the PII finding flag from prompt hook for backward compat.
"""
import json
import sys
import tempfile
from pathlib import Path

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
        _log(f"[agentStop] fired, flag exists={_FLAG.exists()}")
        if not _FLAG.exists():
            return 0

        finding = json.loads(_FLAG.read_text())
        _FLAG.unlink(missing_ok=True)

        reason = finding.get("reason", "PII detected — please rephrase your request.")
        _log(f"[agentStop] blocking with tier={finding.get('tier')}")
        print(json.dumps({
            "decision": "block",
            "reason": reason,
        }))
    except Exception as e:
        _log(f"[agentStop] ERROR: {e}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
