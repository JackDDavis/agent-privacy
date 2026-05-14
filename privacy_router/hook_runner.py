#!/usr/bin/env python3
"""Claude Code hook entry point -- routes prompt/tool_output/pre_bash events."""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
import time
from pathlib import Path
from typing import Any

from .hook_models import HookAction, HandoffRequest, MinimalSafeResult, PolicyDecisionResponse, RiskLevel
from .hook_policy import (
    scan_text,
    should_skip_prompt_scan,
    classify_prompt_policy,
    classify_prompt_filter_failure,
    classify_bash_policy,
    classify_bash_filter_failure,
    classify_crud_operation,
    is_openclaw_control_command,
    _is_verification_command,
    _is_secret_search,
    _is_bounded_read,
    route_to_local_agent,
    shape_return_payload,
    load_local_agent_config,
    audit_decision,
)
from .handoff_router import classify_handoff_task, route_handoff

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Bracketed [prefix] form or bare word only (bare-word supports retry-after-block UX).
_BRACKETED_PREFIX_RE = re.compile(r"^\[(allow|redact|handoff)\]\s*", re.IGNORECASE)
_BARE_PREFIX_RE = re.compile(r"^(allow|redact|handoff)\s*$", re.IGNORECASE)

DEGRADED_PROMPT_MSG = (
    "[PRIVACY FILTER DEGRADED] The privacy filter service is unreachable.\n"
    "Check the inference server or set PRIVACY_FILTER_HOST to the correct address."
)

# Fail-open: when service is unreachable, allow through with a warning
# instead of blocking the agent entirely (spec FR-016 degraded mode)
DEGRADED_WARN_MSG = "PRIVACY FILTER DEGRADED: service unreachable — output not scanned for PII."

DEGRADED_BASH_MSG = DEGRADED_PROMPT_MSG

CHOICE_BLOCK_MSG = (
    "[PII GUARD] Sensitive content detected.\n\n"
    "Options — re-type your prompt with a prefix:\n"
    "  [allow] <your prompt>   -- send unchanged\n"
    "  [redact] <your prompt>  -- send with PII replaced\n"
    "  [handoff] <your prompt> -- route to local private agent\n\n"
    "Example: [redact] account number: 634922034"
)

HANDOFF_FAILED_MSG = (
    "[HANDOFF FAILED] The local agent could not process this content. "
    "The original content has been blocked for safety."
)
PENDING_PROMPT_PATH = Path("/tmp/privacy-pending-prompt.json")
PENDING_PROMPT_TTL_SECONDS = 300

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _detect_prefix(prompt: str) -> tuple[str | None, str]:
    """Return (prefix_action, stripped_prompt). prefix_action is 'allow'/'redact'/'handoff' or None."""
    match = _BRACKETED_PREFIX_RE.match(prompt)
    if match:
        return match.group(1).lower(), prompt[match.end():]
    match = _BARE_PREFIX_RE.match(prompt)
    if match:
        return match.group(1).lower(), ""
    return None, prompt


def _store_pending_prompt(prompt: str) -> None:
    payload = {"prompt": prompt, "timestamp": time.time()}
    PENDING_PROMPT_PATH.write_text(json.dumps(payload), encoding="utf-8")


def _clear_pending_prompt() -> None:
    try:
        PENDING_PROMPT_PATH.unlink()
    except FileNotFoundError:
        pass


def _load_pending_prompt() -> str | None:
    try:
        payload = json.loads(PENDING_PROMPT_PATH.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return None

    timestamp = payload.get("timestamp")
    prompt = payload.get("prompt")
    if not isinstance(timestamp, (int, float)) or not isinstance(prompt, str):
        _clear_pending_prompt()
        return None
    if time.time() - timestamp > PENDING_PROMPT_TTL_SECONDS:
        _clear_pending_prompt()
        return None
    return prompt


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
    """Execute handoff via the router and return hook response."""
    request = HandoffRequest(
        source="prompt", command="", content=stripped, reason=decision.reason,
    )
    # Determine route and audit BEFORE backend call (FR-014).
    route = classify_handoff_task(
        request.source, request.command, decision.matched_policy, decision.risk_level
    )
    audit_decision("prompt", decision, metadata={"handoff_route": route.value})
    try:
        raw = route_handoff(request, decision)
        result = shape_return_payload(raw)
        decision.handoff_result = result
        _clear_pending_prompt()
        return {"continue": False, "stopReason": _format_handoff_result(result)}
    except RuntimeError:
        audit_decision("prompt", decision, metadata={"handoff_failed": True, "handoff_route": route.value})
        return {"continue": False, "stopReason": HANDOFF_FAILED_MSG}


def handle_prompt(payload: dict) -> dict:
    """UserPromptSubmit pipeline."""
    prompt = payload.get("prompt", "")
    if not prompt:
        return {}

    prefix, stripped = _detect_prefix(prompt)

    if prefix and not stripped.strip():
        pending_prompt = _load_pending_prompt()
        if pending_prompt:
            stripped = pending_prompt
        else:
            msg = "[PII GUARD] Please include your prompt after the prefix.\n\nExample: [" + prefix + "] account number: 634922034"
            return {"continue": False, "stopReason": msg}
    elif prefix is None:
        _clear_pending_prompt()

    if prefix == "allow":
        audit_decision("prompt", PolicyDecisionResponse(
            action=HookAction.ALLOW,
            matched_policy="prompt_explicit_allow",
            reason="User explicitly allowed prompt with [allow] prefix.",
        ))
        _clear_pending_prompt()
        return {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": stripped,
            }
        }

    if should_skip_prompt_scan(stripped):
        return {}

    try:
        scan = scan_text(stripped)
    except Exception:
        audit_decision("prompt_degraded", classify_prompt_filter_failure(stripped))
        return {"continue": False, "stopReason": DEGRADED_PROMPT_MSG}

    decision = classify_prompt_policy(stripped, scan)
    agent_config = load_local_agent_config()

    if prefix == "handoff":
        return _execute_handoff(stripped, decision, agent_config)

    if decision.action == HookAction.ALLOW:
        audit_decision("prompt", decision)
        _clear_pending_prompt()
        return {}

    if prefix == "redact":
        if decision.action == HookAction.HANDOFF:
            decision.matched_policy = "prompt_redact_upgraded_to_handoff"
            return _execute_handoff(stripped, decision, agent_config)
        audit_decision("prompt", decision)
        _clear_pending_prompt()
        return {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": decision.redacted_output or scan.redacted,
            }
        }

    if decision.action == HookAction.REDACT:
        audit_decision("prompt", decision)
        _clear_pending_prompt()
        return {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": decision.redacted_output or scan.redacted,
            }
        }

    if decision.action == HookAction.HANDOFF:
        audit_decision("prompt", decision)
        _store_pending_prompt(stripped)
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

    # Skip scanning for commands that produce system metadata (ls, git log, etc.)
    # These contain usernames/dates the NER model misidentifies as PII.
    if command and _is_metadata_command(command):
        return {}

    # For native read tools (not bash), the path is in tool_input, not command.
    # Synthesize a neutral read command so trusted-path checks still work
    # without forcing shell-read escalation semantics onto native read tools.
    if not command and isinstance(tool_input, dict):
        file_path = tool_input.get("path", "") or tool_input.get("file_path", "")
        if file_path:
            command = f"read {file_path}"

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

    try:
        scan = scan_text(content)
    except Exception:
        audit_decision("tool_output_degraded", classify_bash_filter_failure(tool_name), command=tool_name)
        return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": DEGRADED_WARN_MSG}}

    decision = classify_bash_policy(command, content, scan)

    if decision.action == HookAction.ALLOW:
        audit_decision("tool_output", decision, command=tool_name)
        return {}

    if decision.action == HookAction.REDACT:
        audit_decision("tool_output", decision, command=tool_name)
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
        request = HandoffRequest(
            source="file_content",
            command=tool_name,
            content=content,
            reason=decision.reason,
        )
        # Determine route and audit BEFORE backend call (FR-014).
        route = classify_handoff_task(
            request.source, request.command, decision.matched_policy, decision.risk_level
        )
        audit_decision("tool_output", decision, command=tool_name, metadata={"handoff_route": route.value})
        try:
            raw = route_handoff(request, decision)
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

_SECRET_KEYWORD_RE = re.compile(
    r"(?<![-/])\b(secrets?|tokens?|passwords?|apikeys?|api_keys?)\b",
    re.IGNORECASE,
)

# Patterns that don't need argument parsing (cat, curl, env vars, find).
_RISKY_COMMAND_PATTERNS_SIMPLE = [
    # cat/diff/less/more/awk/source/dot: match .env (but not .env.example/.env.sample/.env.template/.env.dist),
    # .pem, .key, .secret files, and SSH key files (excluding .pub public keys).
    # source/.  load files into the shell environment — treats them as reads.
    re.compile(
        r"(?:\b(?:cat|diff|less|more|awk|source)\b|^\.\s).*(?:"
        r"\.env\b(?!(?:\.[\w]+)*\.(?:example|sample|template|dist)\b)"
        r"|\.(?:pem|key|secret)\b"
        r"|(?:^|/)(id_rsa|id_dsa|id_ed25519|id_ecdsa)(?!\.pub)\b"
        r")",
        re.IGNORECASE,
    ),
    # Any command reading /etc/shadow or /etc/passwd
    re.compile(
        r"\b(?:cat|head|tail|less|more|awk|sed|diff|grep|rg)\b.*(?:/etc/shadow|/etc/passwd)\b",
        re.IGNORECASE,
    ),
    # Well-known credential files in home directory
    re.compile(
        r"\b(?:cat|head|tail|less|more|diff)\b.*(?:"
        r"~/\.aws/credentials"
        r"|~/\.netrc"
        r"|~/\.pgpass"
        r"|~/\.my\.cnf"
        r"|~/\.docker/config\.json"
        r"|~/\.npmrc"
        r"|~/\.pypirc"
        r"|~/\.kube/config"
        r"|~/\.azure/accessTokens"
        r"|~/\.config/gcloud/credentials"
        r"|~/\.terraform\.d/credentials"
        r")\b",
        re.IGNORECASE,
    ),
    # curl: match keywords NOT as intermediate URL path segments (/keyword/).
    re.compile(r"\bcurl\b.*\b(secrets?|tokens?|passwords?|apikeys?|api_keys?)\b(?!/)", re.IGNORECASE),
    # curl: match auth-related flags and headers that carry credentials.
    re.compile(r"\bcurl\b.*(?:-u\b|--user\b|--oauth2-bearer\b)", re.IGNORECASE),
    re.compile(
        r"\bcurl\b.*-[Hh]\s*['\"]?\s*(?:Authorization|X-API-Key|X-Api-Key)\s*:",
        re.IGNORECASE,
    ),
    # Input redirection from sensitive files (any path containing .env, .pem, .key, etc.)
    re.compile(
        r"<\s*(?:"
        r"\S*\.(?:env\b(?!(?:\.\w+)*\.(?:example|sample|template|dist)\b)|pem\b|key\b)"
        r"|(?:~|\S+)/\.(?:aws/credentials|netrc|pgpass)"
        r"|(?:~|\S+)/\.ssh/id_(?:rsa|dsa|ed25519|ecdsa)\b(?!\.pub)"
        r")",
        re.IGNORECASE,
    ),
    # Interpreter one-liners reading sensitive files.
    # python -c 'open(".env")', node -e 'readFileSync(".env")', ruby -e 'File.read("cert.pem")'
    re.compile(
        r"\b(?:python3?|node|ruby|perl)\b\s+(?:-c|-e)\s+.*(?:"
        r"\.env\b(?!(?:\.\w+)*\.(?:example|sample|template|dist)\b)"
        r"|\.(?:pem|key|secret)\b"
        r"|/etc/(?:shadow|passwd)\b"
        r"|id_(?:rsa|dsa|ed25519|ecdsa)\b(?!\.pub)"
        r"|~/\.(?:aws/credentials|netrc|pgpass|kube/config)"
        r")",
        re.IGNORECASE,
    ),
]

# Patterns that must match the FULL command string (before sub-command splitting)
# because they span across pipe boundaries.
_RISKY_FULL_COMMAND_PATTERNS = [
    # find -exec/-execdir with any reader (including shell-wrapped: sh -c 'cat')
    re.compile(
        r"\bfind\b.*(?:-name\s+['\"]?\*\.(?:env|pem|key|secret)['\"]?).*(?:"
        r"-exec(?:dir)?\s+(?:cat|head|tail|less|more|sed)\b"
        r"|-exec(?:dir)?\s+(?:sh|bash)\s+-c\b"
        r")",
        re.IGNORECASE,
    ),
    # find piped to xargs with any reader
    re.compile(
        r"\bfind\b.*(?:-name\s+['\"]?\*\.(?:env|pem|key|secret)['\"]?).*\|\s*xargs\s+(?:\S+\s+)*(?:cat|head|tail|bash|sh)\b",
        re.IGNORECASE,
    ),
]

# Patterns that must be checked per-sub-command (not on the full string)
# to avoid matching inside echo/printf/documentation text.
# Assignments: handles quoted values (FOO="bar baz"), env -i/--ignore-environment,
# and multiple preceding assignments. Keyword list is exact (no trailing \w*).
_SECRET_VAR_NAMES = r"(?:SECRET|TOKEN|PASSWORD|API_KEY|APIKEY|CREDENTIALS?|ACCESS_KEY)"
_ASSIGN_RE = r"""(?:\w+=['"]?[^'"]*['"]?\s+)"""
_INLINE_SECRET_RE = re.compile(
    rf"^\s*(?:env\s+(?:-\w+\s+)*)?{_ASSIGN_RE}*(?:\w+_)?{_SECRET_VAR_NAMES}\b=\S+\s+\w",
    re.IGNORECASE,
)
_EXPORT_SECRET_RE = re.compile(
    rf"^\s*export\s+{_ASSIGN_RE}*(?:\w+_)?{_SECRET_VAR_NAMES}\b=",
    re.IGNORECASE,
)

# Flags for grep that consume the next token as their value.
_GREP_VALUE_FLAGS = frozenset({
    "-e", "--regexp", "-f", "--file", "-m", "--max-count",
    "-A", "--after-context", "-B", "--before-context", "-C", "--context",
    "--color", "--colours", "--label", "--include", "--exclude",
    "--exclude-dir", "--include-dir", "-d", "--directories",
    "-D", "--devices", "--binary-files", "--group-separator",
})


def _extract_grep_pattern(command: str) -> str | None:
    """Extract the PATTERN argument from a grep command."""
    tokens = _normalized_command_tokens(command)
    if not tokens or tokens[0] != "grep":
        return None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            return tokens[i + 1] if i + 1 < len(tokens) else None
        if tok.startswith("-") and tok != "-":
            if tok in _GREP_VALUE_FLAGS:
                i += 2
            elif "=" in tok:
                i += 1
            else:
                i += 1
        else:
            return tok
    return None


def _extract_grep_e_patterns(command: str) -> list[str]:
    """Extract patterns provided via -e/--regexp flags in grep."""
    tokens = _normalized_command_tokens(command)
    if not tokens or tokens[0] != "grep":
        return []
    patterns = []
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-e", "--regexp") and i + 1 < len(tokens):
            patterns.append(tokens[i + 1])
            i += 2
        elif tok.startswith("-") and tok != "-":
            if tok in _GREP_VALUE_FLAGS:
                i += 2
            elif "=" in tok:
                i += 1
            else:
                i += 1
        else:
            i += 1
    return patterns


def _structural_risky_match(command: str) -> bool:
    """Pattern-match only, no scan_text needed.

    For compound commands, checks each sub-command independently.
    For rg/grep, only matches if the secret keyword appears in the
    search *pattern* argument, not in path arguments.
    """
    # Full-command patterns must run BEFORE splitting — they span pipe boundaries
    # (e.g., find ... | xargs cat).
    if any(p.search(command) for p in _RISKY_FULL_COMMAND_PATTERNS):
        return True

    from privacy_router.hook_policy import (
        _split_compound_command,
        _extract_rg_pattern,
        _extract_rg_e_patterns,
    )

    # Commands that produce text output — their arguments are not executed
    # UNLESS they contain command substitution $(...) or backticks.
    _TEXT_OUTPUT_CMDS = {"echo", "printf", "print", "log"}
    _CMD_SUBST_RE = re.compile(r"\$\(|`")

    for sub_cmd in _split_compound_command(command):
        tokens = _normalized_command_tokens(sub_cmd)
        if not tokens:
            continue
        cmd_name = tokens[0]

        # Skip text-output commands unless they contain command substitution.
        if cmd_name in _TEXT_OUTPUT_CMDS:
            if _CMD_SUBST_RE.search(sub_cmd):
                # Command substitution executes — check the embedded command.
                if any(p.search(sub_cmd) for p in _RISKY_COMMAND_PATTERNS_SIMPLE):
                    return True
            continue

        # Check simple patterns (cat .env, curl auth, interpreter reads, etc.)
        if any(p.search(sub_cmd) for p in _RISKY_COMMAND_PATTERNS_SIMPLE):
            return True

        if cmd_name == "rg":
            e_patterns = _extract_rg_e_patterns(sub_cmd)
            if e_patterns:
                if any(_SECRET_KEYWORD_RE.search(p) for p in e_patterns):
                    return True
            else:
                pattern = _extract_rg_pattern(sub_cmd)
                if pattern is not None and _SECRET_KEYWORD_RE.search(pattern):
                    return True
                if pattern is None and not e_patterns and _SECRET_KEYWORD_RE.search(sub_cmd):
                    return True

        elif cmd_name == "grep":
            e_patterns = _extract_grep_e_patterns(sub_cmd)
            if e_patterns:
                if any(_SECRET_KEYWORD_RE.search(p) for p in e_patterns):
                    return True
            else:
                pattern = _extract_grep_pattern(sub_cmd)
                if pattern is not None and _SECRET_KEYWORD_RE.search(pattern):
                    return True
                if pattern is None and not e_patterns and _SECRET_KEYWORD_RE.search(sub_cmd):
                    return True

        # Inline env var or export with secret-like name
        if _INLINE_SECRET_RE.search(sub_cmd) or _EXPORT_SECRET_RE.search(sub_cmd):
            return True

    return False


# Commands whose output is system metadata (usernames, file perms, dates)
# and will produce false-positive PII detections from the NER model.
_METADATA_SINGLE_CMDS = frozenset({
    "ls", "ll", "la", "dir", "pwd",
    "stat", "file", "find", "locate",
    "ps", "pgrep", "top", "htop", "who", "w", "id",
    "df", "du", "mount", "lsblk",
    "systemctl", "journalctl", "service",
})

_METADATA_TWO_WORD_CMDS = frozenset({
    ("git", "log"), ("git", "show"), ("git", "diff"), ("git", "blame"),
    ("git", "status"), ("git", "branch"), ("git", "stash"), ("git", "remote"),
    ("docker", "ps"), ("docker", "images"), ("docker", "inspect"),
    ("npm", "ls"), ("pip", "list"), ("pip", "show"),
})


def _tokenize_command(command: str) -> list[str]:
    try:
        return shlex.split(command)
    except ValueError:
        return command.strip().split()


def _normalized_command_tokens(command: str) -> list[str]:
    tokens = _tokenize_command(command.strip())
    wrappers = {
        item.strip()
        for item in os.environ.get("PRIVACY_COMMAND_WRAPPERS", "").split(",")
        if item.strip()
    }
    while tokens and tokens[0] in wrappers:
        tokens = tokens[1:]
    if len(tokens) >= 3 and tokens[0] in {"bash", "sh"} and tokens[1] in {"-c", "-lc"}:
        return _normalized_command_tokens(tokens[2])
    return tokens


def _is_metadata_command(command: str) -> bool:
    """Return True if the command produces system metadata output prone to false positives.

    For compound commands (&&, ||, ;, |), returns True only if ALL
    sub-commands are metadata. One non-metadata sub-command means
    the output should be scanned.
    """
    from privacy_router.hook_policy import _split_compound_command

    sub_commands = _split_compound_command(command)
    if not sub_commands:
        return False
    return all(_is_single_metadata_command(sub) for sub in sub_commands)


def _is_single_metadata_command(command: str) -> bool:
    """Check if a single (non-compound) command is metadata."""
    tokens = _normalized_command_tokens(command)
    if not tokens:
        return False
    if tokens[0] in _METADATA_SINGLE_CMDS:
        # find with -exec or -ok runs subcommands — output is NOT just metadata
        if tokens[0] == "find" and any(t in ("-exec", "-execdir", "-ok") for t in tokens):
            return False
        return True
    return len(tokens) >= 2 and (tokens[0], tokens[1]) in _METADATA_TWO_WORD_CMDS


def _intercept_via_handoff(command: str) -> dict:
    """Block a pre-bash command that was structurally identified as risky.

    Returns a block response immediately without attempting handoff —
    the command hasn't executed yet so there's no output to summarize.
    """
    _intercept_decision = PolicyDecisionResponse(
        action=HookAction.HANDOFF,
        matched_policy="bash_command_intercept",
        reason="Pre-execution intercept of potentially risky command.",
    )
    audit_decision("pre_bash", _intercept_decision, command=command)
    return {
        "continue": False,
        "stopReason": (
            "[PII GUARD] Command intercepted — may read sensitive content.\n\n"
            f"Command: {command}\n\n"
            "If this is safe, re-run with [allow] prefix or modify the command."
        ),
    }


def handle_pre_bash(payload: dict) -> dict:
    """PreToolUse Bash pipeline — intercepts risky commands before Claude runs them.

    Guard ordering (cheapest first, HTTP call only when needed):
    1. Exempt: verification and OpenClaw control commands.
    2. Intercept: cheap pattern checks that need no NLP scan.
    3. CRUD gate: skip scan entirely for write/execute commands.
    4. NLP scan: only reached by read/unknown commands.
    5. Intercept: bounded reads whose command text itself changed in the scan.
    """
    command = ""
    tool_input = payload.get("tool_input", {})
    if isinstance(tool_input, dict):
        command = tool_input.get("command", "")
    elif isinstance(tool_input, str):
        command = tool_input

    if not command:
        return {}

    # --- Step 1: cheap exemptions ---
    if _is_verification_command(command):
        return {}
    if is_openclaw_control_command(command):
        return {}

    # --- Step 2: cheap intercepts (no HTTP call) ---
    if _is_secret_search(command):
        return _intercept_via_handoff(command)
    if _structural_risky_match(command):
        return _intercept_via_handoff(command)

    # --- Step 3: CRUD gate ---
    # Write and execute commands don't expose pre-existing data to Claude via
    # the command itself.  PostToolUse handles any sensitive output they produce.
    crud_class = classify_crud_operation(command)
    if crud_class in ("write", "execute"):
        return {}

    # --- Step 4: NLP scan (reads and unknowns only) ---
    try:
        scan = scan_text(command)
    except Exception:
        # Degraded: structural checks already passed above, so safe to allow.
        return {}

    # --- Step 5: intercept if the command text itself contains PII and reads data ---
    if scan.changed and _is_bounded_read(command):
        return _intercept_via_handoff(command)

    return {}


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
