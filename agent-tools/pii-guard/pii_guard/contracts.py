"""Agent-specific response builders and handoff routing.

Provides response payload constructors for Codex, Claude, and Copilot hook
contracts, plus the HandoffOutcome enum for routing decisions.
"""
from __future__ import annotations

import enum

from pii_guard.classifier import (
    ALLOW_PREFIX, RiskLevel, low_risk_words,
    has_high_risk_spans, has_redactable_pii, has_ssn,
)
from pii_guard.redaction import safe_redacted, heuristic_redacted


# ── Handoff routing ───────────────────────────────────────────────────────────

class HandoffOutcome(enum.Enum):
    model_transform = "model_transform"
    handoff_to_openclaw = "handoff_to_openclaw"


def route_handoff(risk_level: RiskLevel, content_type: str = "text") -> HandoffOutcome:
    """Determine whether to route to frontier model transform or OpenClaw.

    - High risk with raw secrets/keys/bulk PII → handoff_to_openclaw
    - Medium risk with successful redaction → model_transform
    """
    if risk_level == RiskLevel.High:
        return HandoffOutcome.handoff_to_openclaw
    return HandoffOutcome.model_transform


# ── Shared message builders ───────────────────────────────────────────────────

def _high_block_reason() -> str:
    return (
        "[PII GUARD] Your message contains a secret or account number. "
        "Please remove the sensitive value and rephrase."
    )


def _medium_stop_reason(data: dict | None, text: str | None) -> str:
    """Build the numbered-choice stop reason for medium-risk PII."""
    if data and text:
        redacted = safe_redacted(data, text)
        if redacted is None:
            heuristic = heuristic_redacted(text)
            redacted = heuristic if heuristic != text else None
        if redacted:
            return (
                "[PII GUARD] Personal information detected.\n\n"
                "  1  Send redacted — copy the line below and resubmit:\n"
                f"     {redacted}\n\n"
                "  2  Edit — remove the information and resend"
            )
    return (
        "[PII GUARD] Personal information detected.\n\n"
        "  1  Edit — remove the information and resend"
    )


def _low_risk_stop_reason(data: dict | None) -> str:
    """Build the numbered-choice stop reason for low-risk PII (names)."""
    words = low_risk_words(data) if data else []
    detected = ", ".join(f'"{w}"' for w in words) if words else "a name"
    return (
        f"[PII GUARD] Name detected: {detected}\n\n"
        f'  1  Allow — resend prefixed with "{ALLOW_PREFIX}"\n'
        "  2  Edit — remove the name and resend"
    )


# ── Codex response builder ───────────────────────────────────────────────────

def build_codex_response(
    risk_level: RiskLevel,
    *,
    data: dict | None = None,
    text: str | None = None,
    hook_type: str = "prompt",
) -> dict | None:
    """Build a Codex-specific hook response.

    Returns None if no action needed (risk is None_).
    """
    if risk_level == RiskLevel.None_:
        return None

    if hook_type == "prompt":
        if risk_level == RiskLevel.High:
            return {"decision": "block", "reason": _high_block_reason()}
        if risk_level == RiskLevel.Medium:
            return {"decision": "block", "reason": _medium_stop_reason(data, text)}
        if risk_level == RiskLevel.Low:
            words = low_risk_words(data) if data else []
            detected = ", ".join(f'"{w}"' for w in words) if words else "a name"
            return {
                "hookSpecificOutput": {
                    "hookEventName": "UserPromptSubmit",
                    "additionalContext": (
                        f"[PII GUARD] The user's message contains a name: {detected}. "
                        "Before proceeding with the task, ask the user to choose:\n"
                        "  1  Proceed with the name included\n"
                        "  2  Remove the name and rephrase the request\n"
                        "Wait for their numbered reply before continuing."
                    ),
                }
            }
    else:
        # Pre/post-tool hooks
        if risk_level >= RiskLevel.Medium:
            reason = _high_block_reason() if risk_level == RiskLevel.High else _medium_stop_reason(data, text)
            return {"decision": "block", "reason": reason}

    return None


# ── Claude response builder ──────────────────────────────────────────────────

def build_claude_response(
    risk_level: RiskLevel,
    *,
    data: dict | None = None,
    text: str | None = None,
    hook_type: str = "prompt",
) -> dict | None:
    """Build a Claude-specific hook response."""
    if risk_level == RiskLevel.None_:
        return None

    if hook_type == "prompt":
        if risk_level == RiskLevel.High:
            return {"decision": "block", "reason": _high_block_reason()}
        if risk_level == RiskLevel.Medium:
            return {"decision": "block", "reason": _medium_stop_reason(data, text)}
        if risk_level == RiskLevel.Low:
            # Non-blocking guidance via additionalContext (mirrors Codex behavior).
            # See HANDOFF_EVALUATION.md: blocking Low caused 11 false-positive
            # blocks on Claude during evaluation window.
            words = low_risk_words(data) if data else []
            detected = ", ".join(f'"{w}"' for w in words) if words else "a name"
            return {
                "hookSpecificOutput": {
                    "hookEventName": "UserPromptSubmit",
                    "additionalContext": (
                        f"[PII GUARD] The user's message contains a name: {detected}. "
                        "Before proceeding with the task, ask the user to choose:\n"
                        "  1  Proceed with the name included\n"
                        f"  2  Edit the message and resend prefixed with \"{ALLOW_PREFIX}\" to skip this check\n"
                        "Wait for their numbered reply before continuing."
                    ),
                }
            }
    else:
        if risk_level >= RiskLevel.Medium:
            reason = _high_block_reason() if risk_level == RiskLevel.High else _medium_stop_reason(data, text)
            return {"continue": False, "stopReason": reason}

    return None


# ── Copilot response builder ─────────────────────────────────────────────────

def build_copilot_response(
    risk_level: RiskLevel,
    *,
    data: dict | None = None,
    text: str | None = None,
    hook_type: str = "prompt",
) -> dict | None:
    """Build a Copilot-specific hook response."""
    if risk_level == RiskLevel.None_:
        return None

    if hook_type == "prompt":
        if risk_level == RiskLevel.High:
            return {
                "handled": True,
                "handledBy": "pii-guard",
                "responseContent": _high_block_reason(),
            }
        if risk_level == RiskLevel.Medium:
            return {
                "handled": True,
                "handledBy": "pii-guard",
                "responseContent": _medium_stop_reason(data, text),
            }
        if risk_level == RiskLevel.Low:
            # Non-blocking on Copilot: there's no inline-guidance channel
            # equivalent to Claude's additionalContext on userPromptSubmitted.
            # Returning None lets the prompt through; the agent runtime sees
            # no PII response. The audit log still records action="allow"
            # with risk_level="Low" so we can monitor false-positive rates.
            # See HANDOFF_EVALUATION.md: blocking Low caused 16 false-positive
            # blocks on Copilot during evaluation window.
            return None
    else:
        if risk_level >= RiskLevel.Medium:
            reason = _high_block_reason() if risk_level == RiskLevel.High else _medium_stop_reason(data, text)
            return {"continue": False, "stopReason": reason}

    return None


# ── Filter-unavailable warn response ─────────────────────────────────────────

def build_warn_response(agent: str, *, hook_type: str = "tool") -> dict:
    """Build a no-content warning response when the filter service is unavailable.

    No raw content is included in the response.
    """
    reason = "[PII GUARD: filter unavailable — output not scanned]"

    if agent == "copilot" and hook_type == "prompt":
        return {
            "handled": True,
            "handledBy": "pii-guard",
            "responseContent": reason,
        }

    if hook_type == "prompt":
        return {"decision": "block", "reason": reason}

    if agent == "codex":
        return {"decision": "block", "reason": reason}

    return {"continue": False, "stopReason": reason}


def build_block_response(agent: str, *, hook_type: str = "tool") -> dict:
    """Build a no-content block response for high-risk content when filter is unavailable."""
    reason = "[PII GUARD: high-risk content detected — blocked for safety]"

    if agent == "copilot" and hook_type == "prompt":
        return {
            "handled": True,
            "handledBy": "pii-guard",
            "responseContent": reason,
        }

    if hook_type == "prompt":
        return {"decision": "block", "reason": reason}

    if agent == "codex":
        return {"decision": "block", "reason": reason}

    return {"continue": False, "stopReason": reason}
