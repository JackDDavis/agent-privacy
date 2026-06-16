"""Shared runtime helpers for agent hook adapters.

Each adapter (codex/claude/copilot × prompt/pre_bash/post_bash) wraps its
body with the same boilerplate:

  - Capture wall-clock start time.
  - Resolve / generate a turn ``decision_id``.
  - Run the relevant detectors (secrets, NLP filter, injection).
  - Log one :class:`AuditEntry` and return the agent's hook payload.

This module centralizes that boilerplate so a fix in one detector flows
to every adapter without re-editing 10 files.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any

from pii_guard.audit import (
    AuditEntry,
    log_decision,
    make_entry,
    new_decision_id,
    resolve_decision_id,
    write_correlation_token,
)
from pii_guard.injection import (
    INJECTION_BANNER,
    _is_untrusted_source,
    check_injection,
    is_injection,
    prepend_injection_banner,
)
from pii_guard.secrets import (
    has_secrets,
    is_metadata_command,
    scan_secrets,
)


# ── Prompt-hook secret pre-check ─────────────────────────────────────────────

def secret_block_message() -> str:
    return (
        "[PII GUARD] Your prompt appears to contain a credential. "
        "Remove the value and rephrase."
    )


def scan_prompt_for_secrets(text: str) -> tuple[bool, dict]:
    """Return (blocked, scanners_dict). Caller decides response payload."""
    findings = scan_secrets(text or "")
    if not findings:
        return False, {}
    scanners = {
        "secrets": {
            "findings": [
                {"type": f.type, "line_index": f.line_index}
                for f in findings
            ],
        }
    }
    return True, scanners


# ── Pre-bash secret check ─────────────────────────────────────────────────────

def scan_bash_command_for_secrets(command: str) -> tuple[bool, dict]:
    """Scan a bash command string. Metadata commands bypass the scan."""
    if not command or is_metadata_command(command):
        return False, {}
    findings = scan_secrets(command)
    if not findings:
        return False, {}
    return True, {
        "secrets": {
            "findings": [
                {"type": f.type, "line_index": f.line_index}
                for f in findings
            ],
        }
    }


# ── Post-bash secret redaction ────────────────────────────────────────────────

REDACTION_TEMPLATE = "[REDACTED CREDENTIAL: {kind}]"


def redact_secrets_in_output(output: str, command: str | None = None) -> tuple[str, dict]:
    """Replace credential-bearing lines in ``output`` with a redaction notice.

    Metadata commands (e.g. ``git log``) bypass the scan entirely.
    Returns ``(possibly_redacted_output, scanners_dict)``.
    """
    if not output:
        return output, {}
    if command and is_metadata_command(command):
        return output, {}
    findings = scan_secrets(output)
    if not findings:
        return output, {}
    by_line: dict[int, str] = {}
    for f in findings:
        # Prefer the most specific (first) detector type for the line.
        by_line.setdefault(f.line_index, f.type)
    lines = output.splitlines(keepends=False)
    for idx, kind in by_line.items():
        if 0 <= idx < len(lines):
            lines[idx] = REDACTION_TEMPLATE.format(kind=kind)
    return "\n".join(lines), {
        "secrets": {
            "findings": [
                {"type": f.type, "line_index": f.line_index}
                for f in findings
            ],
        },
    }


# ── Post-bash injection check ─────────────────────────────────────────────────

def maybe_inject_banner(
    output: str,
    *,
    tool_name: str | None,
    command: str | None = None,
) -> tuple[str, dict, bool]:
    """If the source is untrusted, run the injection classifier.

    Returns ``(possibly_banner_prefixed_output, scanners_dict, degraded)``.
    Fails open: any network failure leaves the content untouched and
    records ``degraded=True``.
    """
    if not output:
        return output, {}, False
    if not _is_untrusted_source(tool_name, command):
        return output, {
            "injection": {
                "checked": False,
                "skipped_reason": "trusted_source",
            }
        }, False
    result = check_injection(output)
    if result is None:
        return output, {
            "injection": {
                "checked": False,
                "skipped_reason": "service_unavailable",
            }
        }, True
    scanners = {
        "injection": {
            "checked": True,
            "label": result.get("label", "BENIGN"),
            "score": float(result.get("score", 0.0)),
        }
    }
    if is_injection(result):
        if os.environ.get("PRIVACY_INJECTION_BLOCK") == "1":
            return INJECTION_BANNER, scanners, False
        return prepend_injection_banner(output), scanners, False
    return output, scanners, False


# ── AuditEntry construction helper ────────────────────────────────────────────

def emit_audit(
    *,
    decision_id: str,
    agent: str,
    hook_event: str,
    content: str,
    t0: float,
    tool_name: str = "",
    risk_level: str = "None",
    action: str = "allow",
    matched_policy: str = "clean",
    reason: str = "",
    scanners: dict | None = None,
    degraded: bool = False,
) -> None:
    """Build and write an AuditEntry for this hook invocation."""
    latency_ms = (time.perf_counter() - t0) * 1000.0
    entry = make_entry(
        decision_id=decision_id,
        agent=agent,
        hook_event=hook_event,
        content=content,
        tool_name=tool_name,
        risk_level=risk_level,
        action=action,
        matched_policy=matched_policy,
        reason=reason,
        latency_ms=latency_ms,
        scanners=scanners,
        degraded=degraded,
    )
    log_decision(entry)


def begin_turn() -> str:
    """Allocate a fresh decision_id for a prompt and store the correlation token."""
    did = new_decision_id()
    try:
        write_correlation_token(did)
    except Exception:
        pass
    return did


__all__ = [
    "begin_turn",
    "emit_audit",
    "maybe_inject_banner",
    "redact_secrets_in_output",
    "resolve_decision_id",
    "scan_bash_command_for_secrets",
    "scan_prompt_for_secrets",
    "secret_block_message",
]
