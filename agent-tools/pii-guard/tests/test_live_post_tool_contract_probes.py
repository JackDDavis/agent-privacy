"""Live installed-hook post-tool contract probes using dummy payloads."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import pytest
import requests


REPO_ROOT = Path(__file__).resolve().parents[3]
HOME = Path.home()
PYTHON = REPO_ROOT / ".venv" / "bin" / "python"
FILTER_URL = os.environ.get("PII_GUARD_FILTER_URL", "http://127.0.0.1:8005/filter")

DUMMY_SECRET_OUTPUT = 'password = "dummy-secret-value"'
DUMMY_EMAIL_OUTPUT = "contact jane.doe@gmail.com"
DUMMY_PHONE_OUTPUT = "call 555-123-4567"


@dataclass(frozen=True)
class AgentProbe:
    name: str
    hook_path: Path
    make_payloads: Callable[[str], list[dict]]


AGENT_PROBES = [
    AgentProbe(
        name="claude",
        hook_path=HOME / ".claude/hooks/pii_post_bash_hook.py",
        make_payloads=lambda output: [
            {"tool_name": "Bash", "tool_response": {"output": output}},
            {"toolName": "Bash", "tool_response": {"stdout": output}},
        ],
    ),
    AgentProbe(
        name="copilot",
        hook_path=HOME / ".copilot/hooks/pii_post_bash_hook.py",
        make_payloads=lambda output: [
            {"toolName": "Bash", "toolResult": {"textResultForLlm": output}},
            {"tool_name": "Bash", "tool_result": {"text_result_for_llm": output}},
        ],
    ),
    AgentProbe(
        name="codex",
        hook_path=HOME / ".codex/hooks/pii_post_bash_hook.py",
        make_payloads=lambda output: [
            {"toolName": "Bash", "tool_response": {"output": output}},
            {"tool_name": "Bash", "tool_response": {"stdout": output}},
        ],
    ),
]


def _live_filter_redacts(text: str, placeholder: str) -> bool:
    try:
        response = requests.post(FILTER_URL, json={"text": text}, timeout=5)
        response.raise_for_status()
        data = response.json()
    except Exception:
        return False
    return data.get("changed") is True and placeholder in data.get("redacted", "")


@pytest.fixture(scope="module")
def live_filter_available():
    if not _live_filter_redacts(DUMMY_EMAIL_OUTPUT, "[PRIVATE_EMAIL]"):
        pytest.skip("live filter service is unavailable or did not redact dummy private email")
    return True


def _run_installed_hook(agent: AgentProbe, payload: dict) -> dict | None:
    env = os.environ.copy()
    env["PRIVACY_FILTER_REPO"] = str(REPO_ROOT)
    env["PII_GUARD_DECISION_ID"] = "live-post-tool-contract-probe"
    proc = subprocess.run(
        [str(PYTHON if PYTHON.exists() else sys.executable), str(agent.hook_path)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""
    stdout = proc.stdout.strip()
    return json.loads(stdout) if stdout else None


def _primary_payload(agent: AgentProbe, output: str) -> dict:
    return agent.make_payloads(output)[0]


def _assert_agent_contract(agent_name: str, response: dict, expected_output: str) -> None:
    if agent_name == "claude":
        hook_output = response["hookSpecificOutput"]
        assert hook_output["hookEventName"] == "PostToolUse"
        assert hook_output["updatedToolOutput"] == expected_output
        assert "modifiedResult" not in response
        assert "decision" not in response
    elif agent_name == "copilot":
        assert response["modifiedResult"] == {
            "resultType": "success",
            "textResultForLlm": expected_output,
        }
        assert "updatedToolOutput" not in json.dumps(response)
        assert "decision" not in response
    elif agent_name == "codex":
        assert response["decision"] == "block"
        assert expected_output in response["reason"]
        assert "modifiedResult" not in response
        assert "updatedToolOutput" not in json.dumps(response)
    else:
        raise AssertionError(f"unknown agent {agent_name}")


@pytest.mark.integration
@pytest.mark.parametrize("agent", AGENT_PROBES, ids=lambda agent: agent.name)
def test_live_installed_post_tool_clean_output_passes(agent, live_filter_available):
    response = _run_installed_hook(agent, _primary_payload(agent, "ok"))
    assert response is None


@pytest.mark.integration
@pytest.mark.parametrize("agent", AGENT_PROBES, ids=lambda agent: agent.name)
def test_live_installed_post_tool_dummy_secret_contracts(agent):
    response = _run_installed_hook(agent, _primary_payload(agent, DUMMY_SECRET_OUTPUT))
    assert response is not None
    _assert_agent_contract(agent.name, response, "[REDACTED CREDENTIAL: KeywordDetector]")
    assert "dummy-secret-value" not in json.dumps(response)
    assert "stopReason" not in response


@pytest.mark.integration
@pytest.mark.parametrize("agent", AGENT_PROBES, ids=lambda agent: agent.name)
@pytest.mark.parametrize(
    ("raw_output", "expected_output", "raw_fragment"),
    [
        (DUMMY_EMAIL_OUTPUT, "contact [PRIVATE_EMAIL]", "jane.doe@gmail.com"),
        (DUMMY_PHONE_OUTPUT, "call [PRIVATE_PHONE]", "555-123-4567"),
    ],
)
def test_live_installed_post_tool_pii_redaction_contract_variants(
    agent,
    live_filter_available,
    raw_output,
    expected_output,
    raw_fragment,
):
    for payload in agent.make_payloads(raw_output):
        response = _run_installed_hook(agent, payload)
        assert response is not None
        _assert_agent_contract(agent.name, response, expected_output)
        assert raw_fragment not in json.dumps(response)
        assert "stopReason" not in response
