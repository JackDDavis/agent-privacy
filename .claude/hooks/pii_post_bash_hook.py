#!/usr/bin/env python3
"""Claude PostToolUse hook — thin adapter with CRUD gating on tool_name field.

Adds detect-secrets line redaction on tool output and prompt-injection
banner prepending for untrusted sources.
"""
import json
import os
import re
import shlex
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
        has_ssn, has_private_key, has_credential_url, has_real_secrets,
    )
    from pii_guard.client import filter_text, TIMEOUT_OUTPUT, MAX_SCAN_BYTES
    from pii_guard.locations import safe_location_result
    from pii_guard.contracts import build_warn_response, build_block_response
    from pii_guard.hook_runtime import (
        emit_audit,
        maybe_inject_banner,
        redact_secrets_in_output,
        resolve_decision_id,
    )
except Exception:
    filter_text = None

AGENT = "claude"

_HOME_DIR = str(Path.home())
_PATH_RE = re.compile(
    r'(?:"|\')?(?P<path>' + re.escape(_HOME_DIR) + r'/[^\s|&;\'"]+|(?:\./)?(?:specs)/[^\s|&;\'"]+)'
)
_READ_COMMAND_RE = re.compile(
    r'(^|[;&|]\s*)(?:rtk\s+)?(?:read|cat|head|tail|sed|rg|grep|ls|find|nl|wc)\b'
)
_WRITE_OR_NETWORK_RE = re.compile(
    r'(^|[;&|]\s*)(?:rtk\s+)?(?:cp|mv|rm|tee|curl|wget|scp|ssh|gh|git|python|python3|node|npm|pip)\b'
)


def _extract_output(payload: dict) -> str:
    result = payload.get("tool_response") or {}
    if isinstance(result, dict):
        for key in ("output", "stdout"):
            if key in result:
                value = result.get(key)
                return value if isinstance(value, str) else json.dumps(value)
        return json.dumps(result)
    return str(result)


def _extract_path(payload: dict) -> str | None:
    tool_input = payload.get("tool_input") or {}
    if isinstance(tool_input, dict):
        return tool_input.get("path") or tool_input.get("file") or tool_input.get("file_path") or None
    return None


def _extract_command(payload: dict) -> str:
    tool_input = payload.get("tool_input") or {}
    if isinstance(tool_input, dict):
        return tool_input.get("command", "") or ""
    return str(tool_input or "")


def _is_trusted_speckit_command(command: str) -> bool:
    try:
        parts = shlex.split(command)
    except ValueError:
        return False
    if not parts:
        return False
    if parts[0] == "rtk" and len(parts) > 1:
        parts = parts[1:]
    if parts and parts[0] == "bash":
        parts = parts[1:]
    if not parts:
        return False
    script = parts[0]
    return (
        script.startswith(".specify/scripts/bash/")
        or "/.specify/scripts/bash/" in script
    )


def _is_trusted_operational_read_command(command: str) -> bool:
    if not command or _WRITE_OR_NETWORK_RE.search(command):
        return False
    if not _READ_COMMAND_RE.search(command):
        return False
    paths = [m.group("path").rstrip("),.:") for m in _PATH_RE.finditer(command)]
    if not paths:
        return False
    for path in paths:
        loc = safe_location_result(path)
        if loc["should_scan"]:
            return False
    return True


def main() -> int:
    if filter_text is None:
        return 0

    t0 = time.perf_counter()
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0
    decision_id = resolve_decision_id(os.getppid())

    tool_name = payload.get("tool_name") or payload.get("toolName") or ""
    crud = classify_crud("PostToolUse", tool_name)
    if crud in (CRUDClass.Write, CRUDClass.Generate):
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                   content="", t0=t0, tool_name=tool_name,
                   matched_policy="crud_skip")
        return 0

    output = _extract_output(payload)
    if not output:
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                   content="", t0=t0, tool_name=tool_name,
                   matched_policy="empty")
        return 0

    path = _extract_path(payload)
    if path:
        loc = safe_location_result(path)
        if not loc["should_scan"]:
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                       content=output, t0=t0, tool_name=tool_name,
                       matched_policy="safe_path")
            return 0

    command = _extract_command(payload) if tool_name.lower() == "bash" else ""

    # ── Secret redaction on the output ──────────────────────────────────────
    redacted_output, sec_scanners = redact_secrets_in_output(output, command=command)
    if sec_scanners:
        reason = "PII GUARD: credential-like content was replaced before reinjection."
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "updatedToolOutput": redacted_output,
                "additionalContext": reason,
            }
        }))
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                   content=output, t0=t0, tool_name=tool_name,
                   risk_level="High", action="redact",
                   matched_policy="secrets", reason=reason,
                   scanners=sec_scanners)
        return 0

    has_deterministic_high = has_ssn(output) or has_private_key(output) or has_credential_url(output)
    if tool_name.lower() == "bash":
        if not has_deterministic_high and (
            _is_trusted_speckit_command(command)
            or _is_trusted_operational_read_command(command)
        ):
            emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                       content=output, t0=t0, tool_name=tool_name,
                       matched_policy="trusted_local_read")
            return 0

    data = filter_text(output[:MAX_SCAN_BYTES], timeout=TIMEOUT_OUTPUT)
    if data is None:
        if has_deterministic_high:
            print(json.dumps(build_block_response("claude")))
            action, matched = "block", "degraded:high"
        else:
            print(json.dumps(build_warn_response("claude")))
            action, matched = "warn", "degraded"
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                   content=output, t0=t0, tool_name=tool_name,
                   action=action, matched_policy=matched,
                   reason="filter unavailable", degraded=True)
        return 0

    if data.get("changed"):
        redacted = data.get("redacted", output)
        suffix = "\n\n[PII GUARD: truncated content beyond 50KB was not scanned]" \
            if len(output) > MAX_SCAN_BYTES else ""
        # Replace what Claude sees; additionalContext is advisory only.
        entity_types = sorted({
            s.get("entity_group", "?")
            for s in data.get("spans", [])
            if s.get("entity_group")
        })
        entity_summary = f"Detected: {', '.join(entity_types)}" if entity_types else ""
        context_msg = "PII GUARD: sensitive tool output was replaced before reinjection."
        if entity_summary:
            context_msg += f" {entity_summary}."
        if suffix:
            context_msg += suffix
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "updatedToolOutput": redacted + suffix,
                "additionalContext": context_msg,
            }
        }))
        emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
                   content=output, t0=t0, tool_name=tool_name,
                   risk_level="High", action="redact",
                   matched_policy="pii:redacted")
        return 0

    # ── Injection check on untrusted sources ────────────────────────────────
    final_output, inj_scanners, degraded = maybe_inject_banner(
        output, tool_name=tool_name, command=command,
    )
    action = "allow"
    matched = "clean"
    if final_output is not output and final_output != output:
        # Banner was prepended or substituted.
        print(json.dumps({"continue": True, "additionalContext": final_output}))
        action, matched = "warn", "injection"
    emit_audit(decision_id=decision_id, agent=AGENT, hook_event="post_bash",
               content=output, t0=t0, tool_name=tool_name,
               action=action, matched_policy=matched,
               scanners=inj_scanners, degraded=degraded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
