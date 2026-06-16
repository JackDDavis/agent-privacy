#!/usr/bin/env python3
"""Copilot CLI postToolUse hook — thin adapter with CRUD gating, safe-location, fail-closed.

Adds detect-secrets line redaction and prompt-injection banner for untrusted
sources (Outlook MCP / web_fetch / gh).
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
        classify_crud, CRUDClass,
        has_ssn, has_private_key, has_credential_url,
    )
    from pii_guard.client import filter_text, TIMEOUT_OUTPUT, MAX_SCAN_BYTES
    from pii_guard.locations import safe_location_result, extract_path_from_command
    from pii_guard.contracts import build_warn_response, build_block_response
    from pii_guard.hook_runtime import (
        emit_audit,
        maybe_inject_banner,
        redact_secrets_in_output,
        resolve_decision_id,
    )
except Exception:
    filter_text = None

AGENT = "copilot"


def _extract_output(payload: dict) -> str:
    result = payload.get("toolResult") or payload.get("tool_result") or payload.get("tool_response") or {}
    if isinstance(result, dict):
        text = result.get("textResultForLlm") or result.get("text_result_for_llm") or result.get("output") or ""
        return text if isinstance(text, str) else json.dumps(result)
    return str(result)


def _extract_path(payload: dict) -> str | None:
    tool_input = payload.get("tool_input") or payload.get("toolArgs") or {}
    if isinstance(tool_input, dict):
        return tool_input.get("path") or tool_input.get("file") or None
    return None


def _extract_command(payload: dict) -> str:
    tool_input = payload.get("tool_input") or payload.get("toolArgs") or {}
    if isinstance(tool_input, dict):
        return tool_input.get("command", "") or ""
    return str(tool_input or "")


def _build_modified_result(text: str, *, additional_context: str | None = None) -> dict:
    response = {
        "modifiedResult": {
            "resultType": "success",
            "textResultForLlm": text,
        }
    }
    if additional_context:
        response["additionalContext"] = additional_context
    return response


def _truncation_suffix() -> str:
    return "\n\n[PII GUARD: truncated content beyond 50KB was not scanned]"


def main() -> int:
    if filter_text is None:
        return 0

    t0 = time.perf_counter()
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0
    decision_id = resolve_decision_id(os.getppid())

    tool_name = payload.get("toolName") or payload.get("tool_name") or ""
    crud = classify_crud("PostToolUse", tool_name)
    if crud in (CRUDClass.Write, CRUDClass.Generate):
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                   content="", t0=t0, tool_name=tool_name,
                   matched_policy="crud_skip")
        return 0

    output = _extract_output(payload)
    if not output:
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                   content="", t0=t0, tool_name=tool_name, matched_policy="empty")
        return 0

    path = _extract_path(payload)
    command = _extract_command(payload)

    # Try extracting path from bash command if not available from tool args
    if not path and command:
        path = extract_path_from_command(command)

    if path:
        loc = safe_location_result(path)
        if not loc["should_scan"]:
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                       content=output, t0=t0, tool_name=tool_name,
                       matched_policy="safe_path")
            return 0

    # ── Secret redaction ────────────────────────────────────────────────────
    redacted_output, sec_scanners = redact_secrets_in_output(output, command=command)
    if sec_scanners:
        reason = "PII GUARD: credential-like content was replaced before reinjection."
        print(json.dumps(_build_modified_result(redacted_output, additional_context=reason)))
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                   content=output, t0=t0, tool_name=tool_name,
                   risk_level="High", action="redact",
                   matched_policy="secrets", reason=reason,
                   scanners=sec_scanners)
        return 0

    has_deterministic_high = has_ssn(output) or has_private_key(output) or has_credential_url(output)

    data = filter_text(output[:MAX_SCAN_BYTES], timeout=TIMEOUT_OUTPUT)
    if data is None:
        if has_deterministic_high:
            print(json.dumps(build_block_response("copilot")))
            action, matched = "block", "degraded:high"
        else:
            print(json.dumps(build_warn_response("copilot")))
            action, matched = "warn", "degraded"
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                   content=output, t0=t0, tool_name=tool_name,
                   action=action, matched_policy=matched,
                   reason="filter unavailable", degraded=True)
        return 0

    if data.get("changed"):
        redacted = data.get("redacted", output)
        suffix = _truncation_suffix() if len(output) > MAX_SCAN_BYTES else ""
        print(json.dumps(_build_modified_result(
            redacted + suffix,
            additional_context="PII GUARD: sensitive tool output was replaced before reinjection.",
        )))
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                   content=output, t0=t0, tool_name=tool_name,
                   risk_level="High", action="redact",
                   matched_policy="pii:redacted")
        return 0

    # ── Injection check ─────────────────────────────────────────────────────
    output_for_reinjection = output
    output_was_truncated = len(output) > MAX_SCAN_BYTES
    if output_was_truncated:
        output_for_reinjection = output[:MAX_SCAN_BYTES] + _truncation_suffix()

    final_output, inj_scanners, degraded = maybe_inject_banner(
        output_for_reinjection, tool_name=tool_name, command=command,
    )
    action = "allow"
    matched = "clean"
    if final_output != output:
        additional_context = None
        if output_was_truncated:
            additional_context = "PII GUARD: long tool output was truncated before reinjection."
        print(json.dumps(_build_modified_result(final_output, additional_context=additional_context)))
        action = "warn"
        matched = "injection" if final_output != output_for_reinjection else "truncated"
    emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
               content=output, t0=t0, tool_name=tool_name,
               action=action, matched_policy=matched,
               scanners=inj_scanners, degraded=degraded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
