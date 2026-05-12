#!/home/jack/.venvs/shared-tools/bin/python
"""Codex UserPromptSubmit hook — thin adapter delegating to pii_guard.

Tiers:
  HIGH   (block):                secret, account_number, SSN, private keys
  MEDIUM (block + options):      private_phone, private_email, private_address
  LOW    (additionalContext):    private_person — non-blocking choice

Fail-open: if /filter is unreachable, the prompt continues normally.
"""
import json
import sys
from pathlib import Path

PII_GUARD_ROOT = Path("/home/jack/agent-tools/pii-guard")
if str(PII_GUARD_ROOT) not in sys.path:
    sys.path.insert(0, str(PII_GUARD_ROOT))

try:
    from pii_guard.classifier import (
        classify, RiskLevel,
        is_session_resume, is_slash_command, strip_slash_command, has_ssn,
    )
    from pii_guard.client import filter_text, TIMEOUT_FAST
    from pii_guard.contracts import build_codex_response
except Exception:
    classify = None
    RiskLevel = None
    is_session_resume = None
    is_slash_command = None
    strip_slash_command = None
    has_ssn = None
    filter_text = None
    build_codex_response = None


def main() -> int:
    if filter_text is None or classify is None or build_codex_response is None:
        return 0

    try:
        payload = json.load(sys.stdin)
        prompt = payload.get("prompt", "") or ""
        if not prompt:
            return 0
        if is_session_resume(prompt):
            return 0
        if is_slash_command(prompt):
            prompt = strip_slash_command(prompt)
            if not prompt:
                return 0

        # Deterministic SSN pre-check
        if has_ssn(prompt):
            resp = build_codex_response(RiskLevel.High, hook_type="prompt")
            if resp:
                print(json.dumps(resp))
            return 0

        data = filter_text(prompt, timeout=TIMEOUT_FAST)
        if data is None:
            return 0  # fail-open

        risk = classify(prompt, data)
        resp = build_codex_response(risk, data=data, text=prompt, hook_type="prompt")
        if resp:
            print(json.dumps(resp))
    except Exception:
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
