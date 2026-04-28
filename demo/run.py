#!/usr/bin/env python3
"""
privacy-router demo — exercises every hook pathway against the live filter service.

All policy and routing decisions are real (live NER model at 127.0.0.1:8005).
Handoff backends (DIRECT / OPENCLAW) are stubbed so the demo runs without
Ollama or OpenClaw available.

Usage:
    .venv/bin/python demo/run.py            # all scenarios
    .venv/bin/python demo/run.py --list     # list without running
    .venv/bin/python demo/run.py 1 4 9      # run specific scenario numbers
"""
from __future__ import annotations

import json
import sys
import time
import textwrap
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from privacy_router.hook_models import MinimalSafeResult
from privacy_router.hook_runner import (
    handle_prompt,
    handle_tool_output,
    handle_pre_bash,
    _store_pending_prompt,
    _clear_pending_prompt,
)

# ---------------------------------------------------------------------------
# Terminal colours
# ---------------------------------------------------------------------------

RESET  = "\033[0m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
GREEN  = "\033[32m"
YELLOW = "\033[33m"
RED    = "\033[31m"
CYAN   = "\033[36m"
WHITE  = "\033[37m"


def _c(colour: str, text: str) -> str:
    return f"{colour}{text}{RESET}"


# ---------------------------------------------------------------------------
# Stub for handoff backends
# ---------------------------------------------------------------------------

_STUB_RESULT = MinimalSafeResult(
    summary="Sensitive content was processed privately. Key details withheld.",
    actionable="Review the summarized output and proceed without raw PII.",
    withheld="Personal identifiers (account numbers, names, contact info).",
)

_STUB_RAW = json.dumps({
    "summary": _STUB_RESULT.summary,
    "actionable": _STUB_RESULT.actionable,
    "withheld": _STUB_RESULT.withheld,
})


# ---------------------------------------------------------------------------
# Output rendering
# ---------------------------------------------------------------------------

def _render(scenario_num: int, label: str, pipeline: str, pathway: str,
            result: dict, note: str = "") -> None:
    stop      = result.get("continue") is False
    hook_out  = result.get("hookSpecificOutput", {})
    ctx       = hook_out.get("additionalContext", "")
    stop_reason = result.get("stopReason", "")

    if stop and "[PII GUARD]" in stop_reason:
        outcome, colour = "BLOCKED — choice shown", RED
    elif stop and "HANDOFF" in stop_reason.upper():
        outcome, colour = "BLOCKED — handoff failed", RED
    elif stop:
        outcome, colour = "BLOCKED", RED
    elif ctx and "LOCAL AGENT RESULT" in ctx:
        outcome, colour = "HANDOFF — private backend result returned", CYAN
    elif ctx and "PRIVACY FILTER" in ctx.upper():
        outcome, colour = "REDACTED", YELLOW
    elif ctx:
        outcome, colour = "MODIFIED", YELLOW
    else:
        outcome, colour = "ALLOWED", GREEN

    width = 64
    print(f"\n{BOLD}{DIM}{'─' * width}{RESET}")
    print(f"{BOLD}[{scenario_num:02d}] {pipeline} › {pathway}{RESET}")
    if note:
        print(f"     {DIM}{note}{RESET}")
    print(f"  Input : {DIM}{textwrap.shorten(label, width - 10)}{RESET}")
    print(f"  Result: {colour}{BOLD}{outcome}{RESET}")

    if stop_reason:
        first_line = stop_reason.split("\n")[0]
        print(f"  Msg   : {textwrap.shorten(first_line, width - 10)}")
    if ctx:
        first_line = ctx.split("\n")[0]
        print(f"  Output: {DIM}{textwrap.shorten(first_line, width - 10)}{RESET}")


# ---------------------------------------------------------------------------
# Scenario registry
# ---------------------------------------------------------------------------

SCENARIOS: list[tuple[str, str, str, str, callable]] = []
# (pipeline, pathway, label, note, fn)


def _s(pipeline: str, pathway: str, label: str, note: str = ""):
    def decorator(fn):
        SCENARIOS.append((pipeline, pathway, label, note, fn))
        return fn
    return decorator


# ---------------------------------------------------------------------------
# Prompt pipeline
# ---------------------------------------------------------------------------

@_s("Prompt", "ALLOW — clean",
    "What is the capital of France?",
    "No PII detected — passes through unchanged.")
def _p_clean():
    return handle_prompt({"prompt": "What is the capital of France?"})


@_s("Prompt", "ALLOW — scan skipped (resume prompt)",
    "resume session abc12345-1234-5678-abcd-12345678abcd",
    "Resume-style prompts bypass the filter entirely.")
def _p_skip():
    return handle_prompt({"prompt": "resume session abc12345-1234-5678-abcd-12345678abcd"})


@_s("Prompt", "REDACT — auto (email)",
    "Draft a reply to jane.doe@example.com about the Q3 budget review.",
    "Email replaced before Claude sees the prompt.")
def _p_redact_auto():
    return handle_prompt({
        "prompt": "Draft a reply to jane.doe@example.com about the Q3 budget review."
    })


@_s("Prompt", "BLOCK — high-risk (account number)",
    "My account number is 4111111111111111. Can you help me dispute a charge?",
    "User sees the allow / redact / handoff choice menu.")
def _p_block():
    _clear_pending_prompt()
    return handle_prompt({
        "prompt": "My account number is 4111111111111111. Can you help me dispute a charge?"
    })


@_s("Prompt", "ALLOW — bare-word retry after block",
    "allow  (bare word, no brackets)",
    "Loads the prompt stored by scenario 04 via the 5-minute TTL store.")
def _p_retry_allow():
    # Plant the pending prompt that scenario 04 would have stored.
    _store_pending_prompt("My account number is 4111111111111111. Can you help me dispute a charge?")
    return handle_prompt({"prompt": "allow"})


@_s("Prompt", "ALLOW — [allow] explicit prefix",
    "[allow] My account number is 4111111111111111. Can you help me dispute a charge?",
    "Brackets required; bare 'allow me to...' would not match.")
def _p_explicit_allow():
    return handle_prompt({
        "prompt": "[allow] My account number is 4111111111111111. Can you help me dispute a charge?"
    })


@_s("Prompt", "REDACT — [redact] explicit prefix",
    "[redact] Please contact sarah@acme.com or call 202-555-0147.",
    "Both identifiers replaced; Claude sees the cleaned version.")
def _p_explicit_redact():
    return handle_prompt({
        "prompt": "[redact] Please contact sarah@acme.com or call 202-555-0147."
    })


@_s("Prompt", "HANDOFF — [handoff] explicit prefix (backend stubbed)",
    "[handoff] Summarise the risk profile for account 4111111111111111.",
    "Routes to DIRECT or OPENCLAW; result returned as [LOCAL AGENT RESULT].")
def _p_explicit_handoff():
    with patch("privacy_router.hook_runner.route_handoff", return_value=_STUB_RAW), \
         patch("privacy_router.hook_runner.shape_return_payload", return_value=_STUB_RESULT):
        return handle_prompt({
            "prompt": "[handoff] Summarise the risk profile for account 4111111111111111."
        })


# ---------------------------------------------------------------------------
# Tool-output pipeline
# ---------------------------------------------------------------------------

@_s("Tool output", "SKIP — metadata command (ls)",
    "ls -la /home/jack  →  output with username + timestamps",
    "First-token check fires before scan; no false-positive PII from ls.")
def _t_metadata_skip():
    return handle_tool_output({
        "tool_name": "Bash",
        "tool_input": {"command": "ls -la /home/jack"},
        "tool_response": (
            "total 48\n"
            "drwxr-xr-x 8 jack jack 4096 Apr 27 12:00 .\n"
            "-rw-r--r-- 1 jack jack  220 Apr 27 12:00 .bash_logout\n"
            "-rw-r--r-- 1 jack jack 3526 Apr 27 12:00 .bashrc\n"
        ),
    })


@_s("Tool output", "SKIP — metadata command (git log)",
    "git log --oneline -5  →  output with author names + dates",
    "Two-word prefix ('git', 'log') matched; author names not flagged.")
def _t_metadata_git():
    return handle_tool_output({
        "tool_name": "Bash",
        "tool_input": {"command": "git log --oneline -5"},
        "tool_response": (
            "641044b Fix five review issues from PR #6\n"
            "0bce03a Restore executable install entrypoints\n"
            "2ba1398 Jack Davis <jack@example.com> Professionalize project layout\n"
        ),
    })


@_s("Tool output", "ALLOW — trusted agent path (skill doc)",
    "cat ~/.codex/skills/example-skill.md  →  doc with example PII",
    "Path prefix matches trusted agent workspace; allowed without redaction.")
def _t_trusted_path():
    skill_path = str(Path.home() / ".codex" / "skills" / "example-skill.md")
    return handle_tool_output({
        "tool_name": "Bash",
        "tool_input": {"command": f"cat {skill_path}"},
        "tool_response": (
            "# Example Skill\nContact: alice@example.com\nPhone: 555-000-0000\n"
            "This is a skill documentation file with example PII for illustration.\n"
        ),
    })


@_s("Tool output", "REDACT — PII in file content (phone number)",
    "Read /tmp/contact.txt  →  file contains a phone number",
    "Phone number replaced before result reaches Claude.")
def _t_redact_file():
    return handle_tool_output({
        "tool_name": "Read",
        "tool_input": {"file_path": "/tmp/contact.txt"},
        "tool_response": "For billing questions call Sarah at 202-555-0147 ext. 3.",
    })


@_s("Tool output", "HANDOFF — high-risk entity in file (backend stubbed)",
    "cat sensitive.txt  →  file contains an account number",
    "Account number triggers handoff to private backend.")
def _t_handoff_file():
    with patch("privacy_router.hook_runner.route_handoff", return_value=_STUB_RAW), \
         patch("privacy_router.hook_runner.shape_return_payload", return_value=_STUB_RESULT):
        return handle_tool_output({
            "tool_name": "Bash",
            "tool_input": {"command": "cat sensitive.txt"},
            "tool_response": "Account: 4111111111111111\nBalance: $2,340.00\nStatus: overdue",
        })


# ---------------------------------------------------------------------------
# Pre-bash pipeline
# ---------------------------------------------------------------------------

@_s("Pre-bash", "ALLOW — safe command",
    "echo 'hello world'",
    "No PII, no risky pattern — command passes through.")
def _b_allow():
    return handle_pre_bash({"tool_input": {"command": "echo 'hello world'"}})


@_s("Pre-bash", "ALLOW — verification command (exempt)",
    "pytest tests/ -q --tb=short",
    "Verification commands are always exempt; never intercepted.")
def _b_pytest():
    return handle_pre_bash({"tool_input": {"command": "pytest tests/ -q --tb=short"}})


@_s("Pre-bash", "ALLOW — OpenClaw control command (exempt)",
    "openclaw agent --agent main --message 'hello'",
    "OpenClaw control commands are always passed through to prevent loops.")
def _b_openclaw():
    return handle_pre_bash({"tool_input": {"command": "openclaw agent --agent main --message 'hello'"}})


@_s("Pre-bash", "HANDOFF — secret search intercepted (backend stubbed)",
    "rg secrets ~/.config",
    "Secret-search pattern triggers pre-execution intercept → OPENCLAW.")
def _b_secret_search():
    with patch("privacy_router.hook_runner.route_handoff", return_value=_STUB_RAW), \
         patch("privacy_router.hook_runner.shape_return_payload", return_value=_STUB_RESULT):
        return handle_pre_bash({"tool_input": {"command": "rg secrets ~/.config"}})


@_s("Pre-bash", "HANDOFF — risky file read intercepted (backend stubbed)",
    "cat ~/.ssh/id_rsa",
    "Structural pattern (cat + .pem/.key path) triggers intercept.")
def _b_risky_read():
    with patch("privacy_router.hook_runner.route_handoff", return_value=_STUB_RAW), \
         patch("privacy_router.hook_runner.shape_return_payload", return_value=_STUB_RESULT):
        return handle_pre_bash({"tool_input": {"command": "cat ~/.ssh/id_rsa"}})


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _check_service() -> bool:
    try:
        import requests
        requests.get("http://127.0.0.1:8005/health", timeout=2).raise_for_status()
        return True
    except Exception:
        return False


def main() -> None:
    if "--list" in sys.argv:
        print(f"\n{BOLD}privacy-router demo scenarios{RESET}\n")
        for i, (pipeline, pathway, label, note, _) in enumerate(SCENARIOS, 1):
            print(f"  {i:02d}. {BOLD}{pipeline}{RESET} › {pathway}")
            print(f"      {DIM}{textwrap.shorten(label, 60)}{RESET}")
        print()
        return

    # Parse optional scenario numbers from args
    selected: list[int] = []
    for arg in sys.argv[1:]:
        if arg.startswith("-"):
            continue
        try:
            selected.append(int(arg))
        except ValueError:
            pass

    if not _check_service():
        print(f"\n{RED}Filter service not running at 127.0.0.1:8005.{RESET}")
        print("Start it with:")
        print("  cd <repo> && .venv/bin/uvicorn privacy_router.main:app --host 127.0.0.1 --port 8005\n")
        sys.exit(1)

    run_all = not selected
    print(f"\n{BOLD}privacy-router live demo{RESET}  •  filter service: {GREEN}127.0.0.1:8005 ✓{RESET}")
    if not run_all:
        print(f"Running scenarios: {selected}")

    passed = failed = 0
    for i, (pipeline, pathway, label, note, fn) in enumerate(SCENARIOS, 1):
        if not run_all and i not in selected:
            continue
        try:
            result = fn()
            _render(i, label, pipeline, pathway, result, note)
            passed += 1
        except Exception as exc:
            print(f"\n{RED}[{i:02d}] ERROR — {pipeline} › {pathway}{RESET}")
            print(f"  {exc}")
            failed += 1

    width = 64
    colour = GREEN if failed == 0 else YELLOW
    print(f"\n{BOLD}{DIM}{'─' * width}{RESET}")
    print(f"{colour}{BOLD}{passed} passed{', ' + str(failed) + ' failed' if failed else ''}{RESET} "
          f"out of {passed + failed} scenarios\n")


if __name__ == "__main__":
    main()
