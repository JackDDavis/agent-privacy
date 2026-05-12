#!/home/jack/.venvs/shared-tools/bin/python
"""Copilot CLI userPromptSubmitted hook — thin adapter delegating to pii_guard.

OVERRIDE: prefix prompt with "1:" to skip the PII check entirely.
Fail-open: errors are swallowed so the hook never interferes.
"""
import json
import sys
import tempfile
from pathlib import Path

from pii_guard.classifier import (
    classify, RiskLevel,
    is_allow_prefix, is_session_resume,
    is_slash_command, strip_slash_command, has_ssn,
)
from pii_guard.client import filter_text, TIMEOUT_FAST
from pii_guard.contracts import build_copilot_response

_PENDING_DIR = Path(tempfile.gettempdir()) / "copilot_pii_pending"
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
        prompt = payload.get("prompt", "") or ""
        _log(f"[prompt_hook] prompt={repr(prompt[:80])}")
        if not prompt or is_allow_prefix(prompt):
            _clear_flag()
            _log("[prompt_hook] skipped (empty or allowed)")
            return 0
        if is_session_resume(prompt):
            _clear_flag()
            _log("[prompt_hook] skipped (session resume)")
            return 0
        if is_slash_command(prompt):
            prompt = strip_slash_command(prompt)
            if not prompt:
                _clear_flag()
                _log("[prompt_hook] skipped (slash command without arguments)")
                return 0

        # Deterministic SSN pre-check
        if has_ssn(prompt):
            _log("[prompt_hook] HIGH risk (SSN deterministic)")
            resp = build_copilot_response(RiskLevel.High, hook_type="prompt")
            if resp:
                finding = {"tier": "high", "reason": resp["responseContent"]}
                _save_flag(finding)
                print(json.dumps(resp))
            return 0

        data = filter_text(prompt, timeout=TIMEOUT_FAST)
        if data is None:
            _clear_flag()
            _log("[prompt_hook] filter unavailable — fail-open")
            return 0

        risk = classify(prompt, data)
        if risk == RiskLevel.None_:
            _log("[prompt_hook] clean — no PII")
            _clear_flag()
            return 0

        _log(f"[prompt_hook] {risk.value} risk detected")
        resp = build_copilot_response(risk, data=data, text=prompt, hook_type="prompt")
        if resp:
            content = resp.get("responseContent", "PII detected")
            finding = {"tier": risk.value.lower(), "reason": content}
            _save_flag(finding)
            print(json.dumps(resp))
        else:
            _clear_flag()
    except Exception as e:
        _log(f"[prompt_hook] ERROR: {e}")
    return 0


def _save_flag(finding: dict) -> None:
    _PENDING_DIR.mkdir(exist_ok=True)
    flag = _PENDING_DIR / "pii_finding.json"
    flag.write_text(json.dumps(finding))


def _clear_flag() -> None:
    try:
        (_PENDING_DIR / "pii_finding.json").unlink(missing_ok=True)
    except Exception:
        pass


if __name__ == "__main__":
    raise SystemExit(main())
