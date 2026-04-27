#!/usr/bin/env python3
"""Claude Code hook entry point -- routes prompt/tool_output/pre_bash events."""
from __future__ import annotations

import json
import re
import sys
from typing import Any

from hook_models import HookAction, HandoffRequest, MinimalSafeResult, PolicyDecisionResponse, RiskLevel
from hook_policy import (
    ensure_server,
    scan_text,
    should_skip_prompt_scan,
    classify_prompt_policy,
    classify_prompt_filter_failure,
    classify_bash_policy,
    classify_bash_filter_failure,
    is_openclaw_control_command,
    _is_verification_command,
    _is_secret_search,
    _is_bounded_read,
    route_to_local_agent,
    shape_return_payload,
    load_local_agent_config,
    audit_decision,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_PREFIX_RE = re.compile(r"^\[(allow|redact|handoff)\]\s*", re.IGNORECASE)

DEGRADED_PROMPT_MSG = (
    "[PRIVACY FILTER DEGRADED] The privacy filter service is unreachable.\n"
    "Restart it with:\n"
    "  cd <privacy-filter-dir> && .venv/bin/uvicorn main:app --host 127.0.0.1 --port 8005"
)

DEGRADED_BASH_MSG = DEGRADED_PROMPT_MSG

CHOICE_BLOCK_MSG = (
    "[PII GUARD] Sensitive content detected.\n\n"
    "Options:\n"
    "  [allow]   -- send your original prompt unchanged\n"
    "  [redact]  -- send with PII replaced (recommended)\n"
    "  [handoff] -- route to local private agent\n\n"
    "Re-submit your prompt with one of these prefixes."
)

HANDOFF_FAILED_MSG = (
    "[HANDOFF FAILED] The local agent could not process this content. "
    "The original content has been blocked for safety."
)

PRE_BASH_DEGRADED_MSG = (
    "[PRE-BASH DEGRADED] The privacy filter is unavailable. "
    "This command has been blocked because it structurally matches a risky pattern."
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _detect_prefix(prompt: str) -> tuple[str | None, str]:
    """Return (prefix_action, stripped_prompt). prefix_action is 'allow'/'redact'/'handoff' or None."""
    match = _PREFIX_RE.match(prompt)
    if match:
        return match.group(1).lower(), prompt[match.end():]
    return None, prompt


def _format_handoff_result(result: MinimalSafeResult) -> str:
    """Format MinimalSafeResult into the [LOCAL AGENT RESULT] string."""
    parts = ["[LOCAL AGENT RESULT]", result.summary]
    if result.actionable:
        parts.append(result.actionable)
    if result.withheld:
        parts.append(result.withheld)
    return "\n\n".join(parts)


# ---------------------------------------------------------------------------
# Prompt pipeline
# ---------------------------------------------------------------------------


def _execute_handoff(stripped: str, decision, agent_config) -> dict:
    """Execute handoff to local agent and return hook response."""
    request = HandoffRequest(
        source="prompt", command="", content=stripped, reason=decision.reason,
    )
    try:
        raw = route_to_local_agent(agent_config, request)
        result = shape_return_payload(raw)
        decision.handoff_result = result
        audit_decision("prompt", decision)
        return {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "userPromptSubmitResult": _format_handoff_result(result),
            }
        }
    except RuntimeError:
        audit_decision("prompt", decision, metadata={"handoff_failed": True})
        return {"continue": False, "stopReason": HANDOFF_FAILED_MSG}


def handle_prompt(payload: dict) -> dict:
    """UserPromptSubmit pipeline."""
    prompt = payload.get("prompt", "")
    if not prompt:
        return {}

    prefix, stripped = _detect_prefix(prompt)

    # [allow] prefix -> pass through (user explicitly chose allow)
    if prefix == "allow":
        audit_decision("prompt", PolicyDecisionResponse(
            action=HookAction.ALLOW,
            matched_policy="prompt_explicit_allow",
            reason="User explicitly allowed prompt with [allow] prefix.",
        ))
        return {}

    # Ensure filter service
    if not ensure_server():
        decision = classify_prompt_filter_failure(stripped)
        audit_decision("prompt", decision)
        return {"continue": False, "stopReason": DEGRADED_PROMPT_MSG}

    # Skip scan for resume-type prompts
    if should_skip_prompt_scan(stripped):
        return {}

    # Scan
    try:
        scan = scan_text(stripped)
    except Exception:
        decision = classify_prompt_filter_failure(stripped)
        audit_decision("prompt", decision)
        return {"continue": False, "stopReason": DEGRADED_PROMPT_MSG}

    # Classify
    decision = classify_prompt_policy(stripped, scan)
    agent_config = load_local_agent_config()

    if decision.action == HookAction.ALLOW:
        audit_decision("prompt", decision)
        return {}

    # Handle [handoff] prefix -- always handoff regardless of decision
    if prefix == "handoff":
        return _execute_handoff(stripped, decision, agent_config)

    # Handle [redact] prefix
    if prefix == "redact":
        if decision.action == HookAction.HANDOFF:
            # FR-017: [redact] on high-risk upgrades to handoff
            decision.matched_policy = "prompt_redact_upgraded_to_handoff"
            return _execute_handoff(stripped, decision, agent_config)
        else:
            # Force redact
            audit_decision("prompt", decision)
            return {
                "hookSpecificOutput": {
                    "hookEventName": "UserPromptSubmit",
                    "userPromptSubmitResult": decision.redacted_output or scan.redacted,
                }
            }

    # No prefix -- route based on decision
    if decision.action == HookAction.REDACT:
        audit_decision("prompt", decision)
        return {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "userPromptSubmitResult": decision.redacted_output or scan.redacted,
            }
        }

    if decision.action == HookAction.HANDOFF:
        # High-risk -- show choice block (no auto-handoff without prefix)
        audit_decision("prompt", decision)
        return {"continue": False, "stopReason": CHOICE_BLOCK_MSG}

    if decision.action == HookAction.BLOCK:
        audit_decision("prompt", decision)
        return {"continue": False, "stopReason": decision.reason}

    return {"continue": False, "stopReason": "[PII GUARD] Unexpected state."}


# ---------------------------------------------------------------------------
# Tool-output pipeline
# ---------------------------------------------------------------------------


def handle_tool_output(payload: dict) -> dict:
    """PostToolUse pipeline."""
    tool_name = payload.get("tool_name", "")
    tool_response = payload.get("tool_response", "")

    # Extract command from tool_input (Codex passes command here)
    tool_input = payload.get("tool_input", {})
    command = ""
    if isinstance(tool_input, dict):
        command = tool_input.get("command", "")
    elif isinstance(tool_input, str):
        command = tool_input

    # Skip non-Bash tools (Read, Explore, List, etc.) and safe file types
    if _should_skip_tool_output(tool_name, tool_input):
        return {}

    # Skip scanning for commands that produce system metadata (ls, git log, etc.)
    # These contain usernames/dates the NER model misidentifies as PII.
    if command and _is_metadata_command(command):
        return {}

    # Extract content from tool_response
    if isinstance(tool_response, dict):
        content = (
            tool_response.get("content", "")
            or tool_response.get("output", "")
            or json.dumps(tool_response)
        )
    else:
        content = str(tool_response)

    if not content:
        return {}

    if not ensure_server():
        decision = classify_bash_filter_failure(tool_name)
        audit_decision("tool_output", decision, command=tool_name)
        if decision.action == HookAction.BLOCK:
            return {"continue": False, "stopReason": DEGRADED_BASH_MSG}
        return {}

    try:
        scan = scan_text(content)
    except Exception:
        decision = classify_bash_filter_failure(tool_name)
        audit_decision("tool_output", decision, command=tool_name)
        if decision.action == HookAction.BLOCK:
            return {"continue": False, "stopReason": DEGRADED_BASH_MSG}
        return {}

    decision = classify_bash_policy(tool_name, content, scan)
    audit_decision("tool_output", decision, command=tool_name)

    if decision.action == HookAction.ALLOW:
        return {}

    if decision.action == HookAction.REDACT:
        return {
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": (
                    "PRIVACY FILTER: File contained PII that has been redacted. "
                    "Redacted version:\n\n"
                    + (decision.redacted_output or scan.redacted)
                ),
            }
        }

    if decision.action == HookAction.HANDOFF:
        agent_config = load_local_agent_config()
        request = HandoffRequest(
            source="file_content",
            command=tool_name,
            content=content,
            reason=decision.reason,
        )
        try:
            raw = route_to_local_agent(agent_config, request)
            result = shape_return_payload(raw)
            return {
                "continue": False,
                "stopReason": "Content was routed to the local private agent.",
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": _format_handoff_result(result),
                },
            }
        except RuntimeError:
            return {"continue": False, "stopReason": HANDOFF_FAILED_MSG}

    if decision.action == HookAction.BLOCK:
        return {"continue": False, "stopReason": decision.reason}

    return {}


# ---------------------------------------------------------------------------
# Pre-bash pipeline
# ---------------------------------------------------------------------------

_RISKY_COMMAND_PATTERNS = [
    re.compile(r"\brg\b.*\b(secrets?|tokens?|passwords?|apikeys?|api_keys?)\b", re.IGNORECASE),
    re.compile(r"\bgrep\b.*\b(secrets?|tokens?|passwords?|apikeys?|api_keys?)\b", re.IGNORECASE),
    re.compile(r"\bcat\b.*\.(env|pem|key|secret)", re.IGNORECASE),
    re.compile(r"\bcurl\b.*\b(secrets?|tokens?|passwords?|apikeys?|api_keys?)\b", re.IGNORECASE),
]


def _structural_risky_match(command: str) -> bool:
    """Pattern-match only, no scan_text needed."""
    return any(p.search(command) for p in _RISKY_COMMAND_PATTERNS)


# Commands whose output is system metadata (usernames, file perms, dates)
# and will produce false-positive PII detections from the NER model.
_METADATA_COMMAND_PREFIXES = (
    "ls", "ll", "la", "dir", "pwd",
    "stat", "file", "find", "locate",
    "git log", "git show", "git diff", "git blame", "git status",
    "git branch", "git stash", "git remote",
    "ps ", "top", "htop", "who", "w ", "id ",
    "df ", "du ", "mount", "lsblk",
    "systemctl", "journalctl", "service ",
    "docker ps", "docker images", "docker inspect",
    "npm ls", "pip list", "pip show",
)



# File extensions and tool types that are safe to skip scanning
_SAFE_FILE_EXTENSIONS = {
    ".md", ".json", ".yaml", ".yml", ".toml", ".txt", ".cfg", ".ini",
    ".sh", ".bash", ".zsh", ".fish",
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".rb", ".java",
    ".c", ".cpp", ".h", ".hpp", ".cs", ".swift", ".kt",
    ".html", ".css", ".scss", ".less", ".xml", ".svg",
    ".lock", ".gitignore", ".dockerignore", ".editorconfig",
}

_SAFE_TOOL_NAMES = {
    "read", "explore", "list", "glob", "grep", "view",
    "list_directory", "read_file", "search_files",
    "Read", "Explore", "List", "Glob", "Grep", "View",
}


def _should_skip_tool_output(tool_name: str, tool_input) -> bool:
    """Return True if this tool output is safe to skip scanning.

    Skips non-Bash read/explore operations and known-safe file types
    that don't contain user-generated PII content.
    """
    # Skip known safe tool types (file reads, directory listings, searches)
    if tool_name in _SAFE_TOOL_NAMES:
        return True

    # For Bash commands, check metadata command list (handled elsewhere)
    # For other tools, check if they're reading a safe file type
    if isinstance(tool_input, dict):
        path = tool_input.get("path", "") or tool_input.get("file_path", "")
        if path:
            ext = Path(path).suffix.lower()
            if ext in _SAFE_FILE_EXTENSIONS:
                return True

    return False

def _is_metadata_command(command: str) -> bool:
    """Return True if the command produces system metadata output prone to false positives."""
    stripped = command.strip()
    return any(stripped.startswith(p) or stripped == p.strip() for p in _METADATA_COMMAND_PREFIXES)


def handle_pre_bash(payload: dict) -> dict:
    """PreToolUse Bash pipeline -- intercepts risky commands before Claude runs them."""
    command = ""
    tool_input = payload.get("tool_input", {})
    if isinstance(tool_input, dict):
        command = tool_input.get("command", "")
    elif isinstance(tool_input, str):
        command = tool_input

    if not command:
        return {}

    # Verification commands are always exempt
    if _is_verification_command(command):
        return {}

    # OpenClaw control commands are always exempt
    if is_openclaw_control_command(command):
        return {}

    # Check filter service
    if not ensure_server():
        # Degraded mode: structural-only fallback (FR-016)
        if _structural_risky_match(command):
            return {"continue": False, "stopReason": PRE_BASH_DEGRADED_MSG}
        return {}

    # Scan command string
    try:
        scan = scan_text(command)
    except Exception:
        if _structural_risky_match(command):
            return {"continue": False, "stopReason": PRE_BASH_DEGRADED_MSG}
        return {}

    # Check if command should be intercepted
    intercept = False
    if _is_secret_search(command):
        intercept = True
    elif scan.changed and _is_bounded_read(command):
        intercept = True
    elif scan.changed and _structural_risky_match(command):
        intercept = True

    if not intercept:
        return {}

    # Intercept: route to local agent
    agent_config = load_local_agent_config()
    request = HandoffRequest(
        source="bash_command",
        command=command,
        content=command,
        reason="Pre-execution intercept of potentially risky command.",
    )
    try:
        raw = route_to_local_agent(agent_config, request)
        result = shape_return_payload(raw)
        return {
            "continue": False,
            "stopReason": f"[LOCAL EXEC]\n\n{_format_handoff_result(result)}",
        }
    except RuntimeError:
        return {"continue": False, "stopReason": HANDOFF_FAILED_MSG}


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def main() -> None:
    if len(sys.argv) < 3:
        print("{}", flush=True)
        sys.exit(0)

    event = sys.argv[1]
    try:
        payload = json.loads(sys.argv[2])
    except (json.JSONDecodeError, IndexError):
        print("{}", flush=True)
        sys.exit(0)

    handlers = {
        "prompt": handle_prompt,
        "tool_output": handle_tool_output,
        "pre_bash": handle_pre_bash,
    }

    handler = handlers.get(event)
    if handler is None:
        print("{}", flush=True)
        sys.exit(0)

    try:
        result = handler(payload)
    except Exception:
        print(
            json.dumps({"continue": False, "stopReason": "[PII GUARD] Internal error -- blocked for safety."}),
            flush=True,
        )
        sys.exit(0)

    if result:
        print(json.dumps(result), flush=True)

    sys.exit(0)


if __name__ == "__main__":
    main()
