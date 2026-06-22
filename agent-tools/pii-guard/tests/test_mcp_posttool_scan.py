"""MCP post-tool scan behavior (FR-2 / US1 / SC-2).

Once a harness delivers an MCP tool result on the post-tool path (now that the
matchers include ``mcp__.*``), the installed adapter MUST scan it before it
re-enters model context — identically to shell/file output. These tests feed a
*server-generic* ``mcp__example__*`` payload containing a dummy secret through
the real installed adapters and assert the secret is redacted/blocked, never
passed through.

MCP is intentionally generic per Constitution IV: no specific MCP server is
assumed. Tests skip when an installed adapter is absent so they never depend on
one machine's layout.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
HOME = Path.home()
PYTHON = REPO_ROOT / ".venv" / "bin" / "python"

DUMMY_SECRET_OUTPUT = 'password = "dummy-secret-value"'
REDACTED = "[REDACTED CREDENTIAL: KeywordDetector]"

# A generic, unknown MCP tool name. classify_crud defaults unknown mcp__* to
# Read, so it is scanned once Gate 1 (the matcher) delivers it.
MCP_TOOL = "mcp__example__get_record"

_AGENTS = {
    "claude": {
        "hook": HOME / ".claude/hooks/pii_post_bash_hook.py",
        "payload": {"tool_name": MCP_TOOL, "tool_response": {"output": DUMMY_SECRET_OUTPUT}},
    },
    "copilot": {
        "hook": HOME / ".copilot/hooks/pii_post_bash_hook.py",
        "payload": {"toolName": MCP_TOOL, "toolResult": {"textResultForLlm": DUMMY_SECRET_OUTPUT}},
    },
    "codex": {
        "hook": HOME / ".codex/hooks/pii_post_bash_hook.py",
        "payload": {"toolName": MCP_TOOL, "tool_response": {"output": DUMMY_SECRET_OUTPUT}},
    },
}


def _run_hook(hook_path: Path, payload: dict) -> dict | None:
    env = os.environ.copy()
    env["PRIVACY_FILTER_REPO"] = str(REPO_ROOT)
    env["PII_GUARD_DECISION_ID"] = "mcp-posttool-scan-test"
    proc = subprocess.run(
        [str(PYTHON if PYTHON.exists() else sys.executable), str(hook_path)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    stdout = proc.stdout.strip()
    return json.loads(stdout) if stdout else None


@pytest.mark.integration
@pytest.mark.parametrize("agent", sorted(_AGENTS))
def test_mcp_post_tool_secret_is_not_passed_through(agent):
    spec = _AGENTS[agent]
    if not spec["hook"].exists():
        pytest.skip(f"installed {agent} post-tool adapter not present")
    response = _run_hook(spec["hook"], spec["payload"])
    assert response is not None, (
        f"{agent} adapter passed an MCP secret result through unscanned"
    )
    serialized = json.dumps(response)
    assert "dummy-secret-value" not in serialized, (
        f"{agent} leaked raw MCP secret content: {serialized}"
    )


@pytest.mark.integration
@pytest.mark.parametrize("agent", sorted(_AGENTS))
def test_mcp_post_tool_redacts_or_blocks_per_contract(agent):
    spec = _AGENTS[agent]
    if not spec["hook"].exists():
        pytest.skip(f"installed {agent} post-tool adapter not present")
    response = _run_hook(spec["hook"], spec["payload"])
    assert response is not None
    if agent == "claude":
        assert response["hookSpecificOutput"]["updatedToolOutput"] == REDACTED
    elif agent == "copilot":
        assert response["modifiedResult"]["textResultForLlm"] == REDACTED
    elif agent == "codex":
        assert response["decision"] == "block"
        assert REDACTED in response["reason"]
