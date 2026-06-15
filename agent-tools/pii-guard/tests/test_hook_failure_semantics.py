"""Reusable timeout and failure-semantics checks for installed hook adapters."""
from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from pii_guard.client import TIMEOUT_FAST, TIMEOUT_OUTPUT


REPO_ROOT = Path(__file__).resolve().parents[3]
HOME = Path.home()


def _load_hook(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_raw(hook_mod, raw_stdin: str, capsys):
    with patch("sys.stdin", io.StringIO(raw_stdin)):
        code = hook_mod.main()
    out = capsys.readouterr().out.strip()
    return (json.loads(out) if out else None, code)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("agent", "hook_path"),
    [
        ("claude", HOME / ".claude/hooks/pii_prompt_hook.py"),
        ("codex", HOME / ".codex/hooks/pii_prompt_hook.py"),
        ("copilot", HOME / ".copilot/hooks/pii_prompt_hook.py"),
    ],
)
def test_prompt_invalid_json_payload_does_not_crash(agent, hook_path, capsys):
    hook = _load_hook(hook_path, f"{agent}_prompt_invalid_json")
    resp, code = _run_raw(hook, "{not json", capsys)
    assert code == 0
    assert resp is None


@pytest.mark.unit
@pytest.mark.parametrize(
    ("agent", "hook_path", "payload"),
    [
        ("claude", HOME / ".claude/hooks/pii_post_bash_hook.py", {"tool_name": "Bash", "tool_response": {"output": ""}}),
        ("codex", HOME / ".codex/hooks/pii_post_bash_hook.py", {"tool_name": "Bash", "tool_response": {"output": ""}}),
        ("copilot", HOME / ".copilot/hooks/pii_post_bash_hook.py", {"toolName": "bash", "toolResult": {"textResultForLlm": ""}}),
    ],
)
def test_post_tool_empty_output_does_not_scan_or_warn(agent, hook_path, payload, capsys):
    hook = _load_hook(hook_path, f"{agent}_post_empty_output")
    with patch.object(hook, "filter_text") as filter_mock:
        resp, code = _run_raw(hook, json.dumps(payload), capsys)
    assert code == 0
    assert resp is None
    filter_mock.assert_not_called()


def _iter_command_hooks(config: dict):
    for event_name, entries in (config.get("hooks") or {}).items():
        for entry in entries:
            hooks = entry.get("hooks") or [entry]
            for hook in hooks:
                if hook.get("type") == "command":
                    yield event_name, hook


def _hook_timeout(hook: dict) -> int | None:
    return hook.get("timeoutSec") if "timeoutSec" in hook else hook.get("timeout")


@pytest.mark.unit
@pytest.mark.parametrize(
    "config_path",
    [
        REPO_ROOT / "install/claude/settings.json",
        REPO_ROOT / "install/codex/hooks.json",
        REPO_ROOT / ".github/hooks/hooks.json",
    ],
)
def test_installed_config_templates_have_explicit_scan_timeouts(config_path):
    config = json.loads(config_path.read_text(encoding="utf-8"))
    pii_hooks = [
        (event_name, hook)
        for event_name, hook in _iter_command_hooks(config)
        if any(
            marker in (hook.get("command") or hook.get("bash") or "")
            for marker in ("pii_", "hooks/claude/", "hooks/codex/")
        )
    ]
    assert pii_hooks
    for event_name, hook in pii_hooks:
        timeout = _hook_timeout(hook)
        assert timeout is not None, f"{config_path}:{event_name} missing timeout"
        minimum = TIMEOUT_OUTPUT if "PostToolUse" in event_name or "postToolUse" in event_name else TIMEOUT_FAST
        assert timeout >= minimum
