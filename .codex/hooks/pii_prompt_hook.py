#!/usr/bin/env python3
"""Codex UserPromptSubmit hook — thin adapter delegating to pii_guard.

Tiers:
  HIGH   (block):                secret, account_number, SSN, private keys
  MEDIUM (block + options):      private_phone, private_email, private_address
  LOW    (additionalContext):    private_person — non-blocking choice

Fail-closed: if /filter is unreachable, non-empty prompts are blocked.
"""
import json
import os
import sys
import time
from pathlib import Path

HOME_DIR = Path.home()
REPO_DIR = Path(os.environ.get("PRIVACY_FILTER_REPO", HOME_DIR / "privacy-filter")).resolve()
VENV_PYTHON = REPO_DIR / ".venv" / "bin" / "python"
if VENV_PYTHON.exists() and Path(sys.executable) != VENV_PYTHON:
    os.execv(str(VENV_PYTHON), [str(VENV_PYTHON), __file__, *sys.argv[1:]])

PII_GUARD_ROOT = REPO_DIR / "agent-tools" / "pii-guard"
if str(PII_GUARD_ROOT) not in sys.path:
    sys.path.insert(0, str(PII_GUARD_ROOT))

try:
    from pii_guard.classifier import (
        classify, RiskLevel,
        is_session_resume, is_slash_command, strip_slash_command, has_ssn,
    )
    from pii_guard.client import filter_text, TIMEOUT_FAST
    from pii_guard.contracts import (
        build_codex_response,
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
except Exception:
    classify = None

AGENT = "codex"


def main() -> int:
    if classify is None:
        return 0

    t0 = time.perf_counter()
    try:
        payload = json.load(sys.stdin)
        prompt = payload.get("prompt", "") or ""
        decision_id = begin_turn()

        if not prompt:
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content="", t0=t0, matched_policy="empty")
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
            resp = build_codex_response(RiskLevel.High, hook_type="prompt")
            if resp and "reason" in resp:
                resp["reason"] = reason
            if resp:
                print(json.dumps(resp))
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content=prompt, t0=t0, risk_level="High", action="block",
                       matched_policy="secrets", reason=reason, scanners=sec_scanners)
            return 0

        if has_ssn(prompt):
            resp = build_codex_response(RiskLevel.High, hook_type="prompt")
            if resp:
                print(json.dumps(resp))
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                       content=prompt, t0=t0, risk_level="High", action="block",
                       matched_policy="pii:ssn")
            return 0

        data = filter_text(prompt, timeout=TIMEOUT_FAST)
        if data is None:
            resp = build_codex_response(RiskLevel.High, hook_type="prompt")
            if resp:
                resp["reason"] = "[PII GUARD: filter unavailable — output not scanned]"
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
        resp = build_codex_response(risk, data=data, text=prompt, hook_type="prompt")
        action = "block" if resp and resp.get("decision") == "block" else "allow"
        if risk == RiskLevel.Medium and action == "block":
            save_pending_prompt(
                agent=AGENT,
                decision_id=decision_id,
                prompt=prompt,
                redacted=data.get("redacted") if isinstance(data, dict) else None,
                risk_level=risk.value,
            )
        elif risk == RiskLevel.None_:
            clear_pending_prompt(AGENT)
        if resp:
            print(json.dumps(resp))
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="prompt",
                   content=prompt, t0=t0, risk_level=risk.value, action=action,
                   matched_policy=f"risk:{risk.value}", scanners=scanners)
    except Exception:
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
