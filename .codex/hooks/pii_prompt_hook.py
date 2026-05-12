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

from pii_guard.classifier import (
    classify, classify_crud, CRUDClass, RiskLevel,
    is_session_resume, is_slash_command, strip_slash_command, has_ssn,
)
from pii_guard.client import filter_text, TIMEOUT_FAST
from pii_guard.contracts import build_codex_response


def main() -> int:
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

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
