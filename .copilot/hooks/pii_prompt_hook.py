#!/usr/bin/env python3
"""Copilot CLI userPromptSubmitted hook — thin adapter delegating to pii_guard.

OVERRIDE: prefix prompt with "1:" to skip the PII check entirely.
Fail-closed when /filter is unavailable; unexpected adapter errors still fail open.
"""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

_REPO_DIR = Path(os.environ.get("PRIVACY_FILTER_REPO", Path(__file__).resolve().parent.parent.parent)).resolve()
_VENV_PYTHON = _REPO_DIR / ".venv" / "bin" / "python"
if _VENV_PYTHON.exists() and Path(sys.executable) != _VENV_PYTHON:
    os.execv(str(_VENV_PYTHON), [str(_VENV_PYTHON), __file__, *sys.argv[1:]])

_PII_GUARD_ROOT = _REPO_DIR / "agent-tools" / "pii-guard"
if str(_PII_GUARD_ROOT) not in sys.path:
    sys.path.insert(0, str(_PII_GUARD_ROOT))

from pii_guard.classifier import (
    classify, RiskLevel,
    is_allow_prefix, is_session_resume,
    is_slash_command, strip_slash_command, has_ssn,
)
from pii_guard.client import filter_text, TIMEOUT_FAST
from pii_guard.contracts import (
    build_copilot_response,
    build_handoff_missing_response,
    build_handoff_selected_response,
)
from pii_guard.hook_runtime import (
    begin_turn,
    emit_audit,
    scan_prompt_for_secrets,
    secret_block_message,
)
from pii_guard.pending import (
    clear_pending_prompt,
    is_handoff_selection,
    load_pending_prompt,
    save_pending_prompt,
)

AGENT = "copilot"

_PENDING_DIR = Path(tempfile.gettempdir()) / "copilot_pii_pending"
_LOG = _PENDING_DIR / "hook_debug.log"


def _log(msg: str) -> None:
    try:
        _PENDING_DIR.mkdir(exist_ok=True)
        with open(_LOG, "a") as f:
            f.write(f"{msg}\n")
    except Exception:
        pass


def _save_flag(finding: dict) -> None:
    _PENDING_DIR.mkdir(exist_ok=True)
    flag = _PENDING_DIR / "pii_finding.json"
    flag.write_text(json.dumps(finding))


def _clear_flag() -> None:
    try:
        (_PENDING_DIR / "pii_finding.json").unlink(missing_ok=True)
    except Exception:
        pass


def main() -> int:
    t0 = time.perf_counter()
    try:
        payload = json.load(sys.stdin)
        prompt = payload.get("prompt", "") or ""
        decision_id = begin_turn()

        # Always clear stale flags from previous turns up front.
        # A new flag is only written below if THIS prompt is flagged.
        _clear_flag()

        if not prompt:
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content=prompt, t0=t0, matched_policy="empty")
            return 0
        pending = load_pending_prompt(AGENT)
        if pending and is_handoff_selection(prompt):
            _, pending_path = pending
            resp = build_handoff_selected_response(AGENT, str(pending_path))
            print(json.dumps(resp))
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content="", t0=t0, action="allow",
                       matched_policy="pending_handoff_selected")
            return 0
        if is_handoff_selection(prompt):
            print(json.dumps(build_handoff_missing_response(AGENT)))
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content="", t0=t0, action="block",
                       matched_policy="pending_handoff_missing")
            return 0
        if is_allow_prefix(prompt):
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content=prompt, t0=t0,
                       matched_policy="allow_prefix")
            return 0
        if is_session_resume(prompt):
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content=prompt, t0=t0, matched_policy="session_resume")
            return 0
        if is_slash_command(prompt):
            prompt = strip_slash_command(prompt)
            if not prompt:
                emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                           content="", t0=t0, matched_policy="slash_command")
                return 0

        blocked, sec_scanners = scan_prompt_for_secrets(prompt)
        if blocked:
            reason = secret_block_message()
            resp = build_copilot_response(RiskLevel.High, hook_type="prompt")
            if resp:
                resp["responseContent"] = reason
                _save_flag({"tier": "high", "reason": reason})
                print(json.dumps(resp))
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content=prompt, t0=t0, risk_level="High", action="block",
                       matched_policy="secrets", reason=reason, scanners=sec_scanners)
            return 0

        if has_ssn(prompt):
            resp = build_copilot_response(RiskLevel.High, hook_type="prompt")
            if resp:
                _save_flag({"tier": "high", "reason": resp["responseContent"]})
                print(json.dumps(resp))
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content=prompt, t0=t0, risk_level="High", action="block",
                       matched_policy="pii:ssn")
            return 0

        data = filter_text(prompt, timeout=TIMEOUT_FAST)
        if data is None:
            resp = build_copilot_response(RiskLevel.High, hook_type="prompt")
            if resp:
                resp["responseContent"] = "[PII GUARD: filter unavailable — output not scanned]"
                _save_flag({"tier": "degraded", "reason": resp["responseContent"]})
                print(json.dumps(resp))
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content=prompt, t0=t0, action="block",
                       matched_policy="degraded", reason="filter unavailable",
                       scanners={"nlp_filter": {"available": False,
                                                "high_risk_spans": 0,
                                                "medium_risk_spans": 0,
                                                "low_risk_spans": 0}},
                       degraded=True)
            return 0

        scanners: dict = {}
        risk = classify(prompt, data, scanners=scanners)
        spans = data.get("spans", []) if isinstance(data, dict) else []
        scanners["nlp_filter"] = {
            "available": True,
            "high_risk_spans": sum(1 for s in spans if s.get("entity_group") in ("secret", "account_number")),
            "medium_risk_spans": sum(1 for s in spans if s.get("entity_group") in ("private_phone", "private_email", "private_address", "private_url")),
            "low_risk_spans": sum(1 for s in spans if s.get("entity_group") in ("private_person", "private_date")),
        }
        if risk == RiskLevel.None_:
            clear_pending_prompt(AGENT)
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content=prompt, t0=t0, action="allow",
                       matched_policy="clean", scanners=scanners)
            return 0

        resp = build_copilot_response(risk, data=data, text=prompt, hook_type="prompt")
        if risk == RiskLevel.Medium and resp:
            save_pending_prompt(
                agent=AGENT,
                decision_id=decision_id,
                prompt=prompt,
                redacted=data.get("redacted") if isinstance(data, dict) else None,
                risk_level=risk.value,
            )
        if resp:
            content = resp.get("responseContent", "PII detected")
            _save_flag({"tier": risk.value.lower(), "reason": content})
            print(json.dumps(resp))
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                   content=prompt, t0=t0, risk_level=risk.value,
                   action="block" if resp else "allow",
                   matched_policy=f"risk:{risk.value}", scanners=scanners)
    except Exception as e:
        _log(f"[prompt_hook] ERROR: {e}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
