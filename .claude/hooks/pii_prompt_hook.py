#!/home/jack/.venvs/shared-tools/bin/python
"""Claude UserPromptSubmit hook — thin adapter delegating to pii_guard.

Supports allow-prefix bypass (1:) and session resume bypass.
Fail-open: if /filter is unreachable, the prompt continues normally.
"""
import json
import sys

from pii_guard.classifier import (
    classify, RiskLevel,
    is_allow_prefix, strip_allow_prefix, is_session_resume,
    is_slash_command, strip_slash_command, has_ssn,
)
from pii_guard.client import filter_text, TIMEOUT_FAST
from pii_guard.contracts import build_claude_response


def main() -> int:
    payload = json.load(sys.stdin)
    prompt = payload.get("prompt", "") or ""
    if not prompt:
        return 0
    if is_allow_prefix(prompt):
        return 0
    if is_session_resume(prompt):
        return 0
    if is_slash_command(prompt):
        prompt = strip_slash_command(prompt)
        if not prompt:
            return 0

    # Deterministic SSN pre-check
    if has_ssn(prompt):
        resp = build_claude_response(RiskLevel.High, hook_type="prompt")
        if resp:
            print(json.dumps(resp))
        return 0

    data = filter_text(prompt, timeout=TIMEOUT_FAST)
    if data is None:
        return 0  # fail-open

    risk = classify(prompt, data)
    resp = build_claude_response(risk, data=data, text=prompt, hook_type="prompt")
    if resp:
        print(json.dumps(resp))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
