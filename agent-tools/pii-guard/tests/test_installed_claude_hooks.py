from pathlib import Path

_HOME = str(Path.home())

"""Installed hook tests for Claude PII hooks.

Tests the thin adapter scripts in {_HOME}/.claude/hooks/ by importing them
as modules and simulating hook payloads via mocked stdin.
"""
import importlib.util
import io
import json
import os
import sys
from unittest.mock import patch, MagicMock

import pytest

def _load_hook(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

_HOOKS_DIR = f"{_HOME}/.claude/hooks"
prompt_hook = _load_hook(f"{_HOOKS_DIR}/pii_prompt_hook.py", "claude_prompt_hook")
pre_bash_hook = _load_hook(f"{_HOOKS_DIR}/pii_pre_bash_hook.py", "claude_pre_bash_hook")
post_bash_hook = _load_hook(f"{_HOOKS_DIR}/pii_post_bash_hook.py", "claude_post_bash_hook")


class _noop_ctx:
    def __enter__(self): return self
    def __exit__(self, *a): pass


def _run_hook(hook_mod, payload: dict, capsys, filter_mock=None):
    ctx = patch.object(hook_mod, 'filter_text', filter_mock) if filter_mock is not None else _noop_ctx()
    with ctx:
        with patch("sys.stdin", io.StringIO(json.dumps(payload))):
            code = hook_mod.main()
    out = capsys.readouterr().out.strip()
    return (json.loads(out) if out else None, code)


class TestClaudePromptHook:
    @pytest.mark.unit
    def test_clean_prompt_passes(self, capsys):
        mock_ft = MagicMock(return_value={"spans": []})
        resp, code = _run_hook(prompt_hook, {"prompt": "hello world"}, capsys, filter_mock=mock_ft)
        assert resp is None

    @pytest.mark.unit
    def test_session_resume_passes(self, capsys):
        resp, code = _run_hook(prompt_hook, {"prompt": "resume session abc-123"}, capsys)
        assert resp is None

    @pytest.mark.unit
    def test_codex_resume_passes(self, capsys):
        resp, code = _run_hook(prompt_hook, {"prompt": "codex resume abc-123"}, capsys)
        assert resp is None

    @pytest.mark.unit
    def test_allow_prefix_bypasses(self, capsys):
        resp, code = _run_hook(prompt_hook, {"prompt": "1: proceed with Alice"}, capsys)
        assert resp is None

    @pytest.mark.unit
    def test_prompt_email_medium(self, capsys):
        data = {"spans": [{"entity_group": "private_email", "score": 0.9, "word": "a@b.com"}]}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(prompt_hook, {"prompt": "email me at a@b.com"}, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["decision"] == "block"
        assert "Route to OpenClaw" in resp["reason"]

    @pytest.mark.unit
    def test_prompt_email_medium_saves_pending_handoff(self, capsys, tmp_path):
        data = {"spans": [{"entity_group": "private_email", "score": 0.9, "word": "a@b.com"}]}
        mock_ft = MagicMock(return_value=data)
        with patch.dict(os.environ, {"PII_GUARD_PENDING_DIR": str(tmp_path)}):
            resp, code = _run_hook(
                prompt_hook,
                {"prompt": "check junk mail for a@b.com"},
                capsys,
                filter_mock=mock_ft,
            )
        assert resp is not None
        pending_files = list(tmp_path.glob("claude-*.json"))
        assert len(pending_files) == 1
        pending = json.loads(pending_files[0].read_text())
        assert pending["prompt"] == "check junk mail for a@b.com"

    @pytest.mark.unit
    def test_handoff_selection_uses_pending_prompt(self, capsys, tmp_path):
        with patch.dict(os.environ, {"PII_GUARD_PENDING_DIR": str(tmp_path)}):
            pending_path = prompt_hook.save_pending_prompt(
                agent="claude",
                decision_id="test-decision",
                prompt="check junk mail for a@b.com",
                redacted="check junk mail for [PRIVATE_EMAIL]",
            )
            mock_ft = MagicMock()
            completed = MagicMock(returncode=0, stdout="answer: done\n", stderr="")
            with patch("pii_guard.contracts.subprocess.run", return_value=completed) as run_mock:
                resp, code = _run_hook(
                    prompt_hook,
                    {"prompt": "2"},
                    capsys,
                    filter_mock=mock_ft,
                )
        mock_ft.assert_not_called()
        assert resp is not None
        assert resp["decision"] == "block"
        assert "OpenClaw handoff result" in resp["reason"]
        assert "answer: done" in resp["reason"]
        assert "a@b.com" not in resp["reason"]
        run_mock.assert_called_once()
        assert str(pending_path) in run_mock.call_args.args[0]

    @pytest.mark.unit
    def test_handoff_selection_without_pending_blocks(self, capsys, tmp_path):
        with patch.dict(os.environ, {"PII_GUARD_PENDING_DIR": str(tmp_path)}):
            mock_ft = MagicMock()
            resp, code = _run_hook(
                prompt_hook,
                {"prompt": "2"},
                capsys,
                filter_mock=mock_ft,
            )
        mock_ft.assert_not_called()
        assert resp is not None
        assert resp["decision"] == "block"
        assert "no pending blocked prompt" in resp["reason"]

    @pytest.mark.unit
    def test_prompt_name_low(self, capsys):
        data = {"spans": [{"entity_group": "private_person", "score": 0.9, "word": "Alice"}]}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(prompt_hook, {"prompt": "Ask Alice"}, capsys, filter_mock=mock_ft)
        # Non-blocking after HANDOFF_EVALUATION fix: emits additionalContext, not a block.
        assert resp is not None
        assert "decision" not in resp
        assert resp["hookSpecificOutput"]["hookEventName"] == "UserPromptSubmit"
        assert "Alice" in resp["hookSpecificOutput"]["additionalContext"]

    @pytest.mark.unit
    def test_prompt_secret_high(self, capsys):
        data = {"spans": [{"entity_group": "secret", "score": 0.9, "word": "sk-abc"}]}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(prompt_hook, {"prompt": "use sk-abc"}, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["decision"] == "block"

    @pytest.mark.unit
    def test_filter_unavailable_fail_closed(self, capsys):
        mock_ft = MagicMock(return_value=None)
        resp, code = _run_hook(prompt_hook, {"prompt": "hello"}, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["decision"] == "block"
        assert "filter unavailable" in resp["reason"]

    @pytest.mark.unit
    def test_ssn_deterministic(self, capsys):
        resp, code = _run_hook(prompt_hook, {"prompt": "SSN is 123-45-6789"}, capsys)
        assert resp is not None
        assert resp["decision"] == "block"


class TestClaudePreBashHook:
    @pytest.mark.unit
    def test_clean_command_passes(self, capsys):
        resp, code = _run_hook(pre_bash_hook, {"tool_input": {"command": "ls"}}, capsys)
        assert resp is None

    @pytest.mark.unit
    def test_sensitive_dummy_file_read_blocks_without_filter(self, capsys):
        resp, code = _run_hook(pre_bash_hook, {"tool_input": {"command": "cat dummy.env"}}, capsys)
        assert resp is not None
        assert resp["decision"] == "block"

    @pytest.mark.unit
    def test_hook_runner_failure_blocks(self, capsys):
        with patch.object(pre_bash_hook, "handle_pre_bash", side_effect=RuntimeError("boom")):
            resp, code = _run_hook(pre_bash_hook, {"tool_input": {"command": "cat dummy.txt"}}, capsys)
        assert resp is not None
        assert resp["decision"] == "block"
        assert "Internal error" in resp["reason"]


class TestClaudePostBashHook:
    @pytest.mark.unit
    def test_clean_output_passes(self, capsys):
        data = {"spans": [], "changed": False}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_response": {"output": "ok"},
        }, capsys, filter_mock=mock_ft)
        assert resp is None

    @pytest.mark.unit
    def test_empty_output_passes_without_filter_call(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_response": {"output": ""},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_pii_redacted_real_secrets(self, capsys):
        data = {"changed": True, "redacted": "[SECRET]", "spans": [{"entity_group": "secret", "score": 0.9, "word": "sk-key"}]}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_response": {"output": "sk-key"},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
        assert resp["hookSpecificOutput"]["updatedToolOutput"] == "[SECRET]"
        assert "sk-key" not in resp["hookSpecificOutput"]["additionalContext"]

    @pytest.mark.unit
    def test_live_probe_dummy_secret_uses_updated_tool_output(self, capsys):
        output = 'password = "dummy-secret-value"'
        mock_ft = MagicMock(return_value={"spans": [], "changed": False})
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_response": {"output": output},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        hook_output = resp["hookSpecificOutput"]
        assert hook_output["hookEventName"] == "PostToolUse"
        assert hook_output["updatedToolOutput"] == "[REDACTED CREDENTIAL: KeywordDetector]"
        assert "dummy-secret-value" not in json.dumps(resp)
        assert "stopReason" not in resp

    @pytest.mark.unit
    def test_live_probe_private_email_redacted_with_updated_tool_output(self, capsys):
        data = {
            "changed": True,
            "redacted": "contact [PRIVATE_EMAIL]",
            "spans": [{"entity_group": "private_email", "score": 0.9, "word": "person@example.test"}],
        }
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {
            "toolName": "Bash",
            "tool_response": {"output": "contact person@example.test"},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["hookSpecificOutput"]["updatedToolOutput"] == "contact [PRIVATE_EMAIL]"
        assert "person@example.test" not in json.dumps(resp)
        assert "stopReason" not in resp

    @pytest.mark.unit
    def test_live_probe_truncation_note_added_to_updated_tool_output(self, capsys):
        output = "x" * (post_bash_hook.MAX_SCAN_BYTES + 1)
        data = {
            "changed": True,
            "redacted": "[SECRET]",
            "spans": [{"entity_group": "secret", "score": 0.9, "word": "dummy"}],
        }
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_response": {"output": output},
        }, capsys, filter_mock=mock_ft)
        assert "truncated content beyond 50KB was not scanned" in resp["hookSpecificOutput"]["updatedToolOutput"]

    @pytest.mark.unit
    def test_edit_tool_not_scanned(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Edit",
            "tool_response": {"output": "file edited"},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_write_tool_not_scanned(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Write",
            "tool_response": {"output": "file written"},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_read_tool_scanned(self, capsys):
        data = {"spans": [], "changed": False}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Read",
            "tool_response": {"output": "file content"},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_called_once()

    @pytest.mark.unit
    def test_trusted_config_path_passes(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Read",
            "tool_input": {"path": f"{_HOME}/.claude/hooks/pii_prompt_hook.py"},
            "tool_response": {"output": "hook code"},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_trusted_file_path_passes(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Read",
            "tool_input": {"file_path": r"\\wsl.localhost\Ubuntu\home\jack\.copilot\session-state\196983a7-675b-4bba-862a-5c88588c923c\plan.md"},
            "tool_response": {"output": "plan content"},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_relative_specs_file_path_passes(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Read",
            "tool_input": {"file_path": "specs/001-pii-guard-rehardening/spec.md"},
            "tool_response": {"output": "spec content"},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_sensitive_env_under_trusted_scanned(self, capsys):
        data = {"spans": [], "changed": False}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Read",
            "tool_input": {"path": f"{_HOME}/.claude/.env"},
            "tool_response": {"output": "API_KEY=secret"},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_called_once()

    @pytest.mark.unit
    def test_filter_unavailable_fail_closed(self, capsys):
        mock_ft = MagicMock(return_value=None)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_response": {"output": "some output"},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert "some output" not in resp.get("stopReason", "")

    @pytest.mark.unit
    def test_trusted_speckit_setup_bash_output_passes_when_filter_unavailable(self, capsys):
        mock_ft = MagicMock(return_value=None)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_input": {"command": "bash .specify/scripts/bash/setup-plan.sh --json 2>&1"},
            "tool_response": {
                "output": (
                    f"Copied plan template to {_HOME}/specs/003-pii-guard-detectors/plan.md\n"
                    + json.dumps({"FEATURE_SPEC": f"{_HOME}/specs/003-pii-guard-detectors/spec.md"})
                )
            },
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_trusted_speckit_setup_with_high_risk_output_still_blocks_when_filter_unavailable(self, capsys):
        mock_ft = MagicMock(return_value=None)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_input": {"command": "bash .specify/scripts/bash/setup-plan.sh --json 2>&1"},
            "tool_response": {"output": "SSN: 123-45-6789"},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["continue"] is False

    @pytest.mark.unit
    def test_trusted_privacy_router_read_output_passes_when_filter_unavailable(self, capsys):
        mock_ft = MagicMock(return_value=None)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_input": {
                "command": (
                    f"rtk ls {_HOME}/privacy_router/ 2>/dev/null && "
                    f"rtk read {_HOME}/privacy_router/hook_runner.py 2>/dev/null | head -60 || "
                    'echo "NOT_FOUND"'
                )
            },
            "tool_response": {
                "output": (
                    "hook_runner.py\n"
                    "CHOICE_BLOCK_MSG = \"[redact] account number: [ACCOUNT_NUMBER]\""
                )
            },
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_trusted_read_command_with_sensitive_path_still_scans(self, capsys):
        data = {"spans": [], "changed": False}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_input": {"command": f"rtk read {_HOME}/privacy_router/.env"},
            "tool_response": {"output": "API_KEY=placeholder"},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_called_once()

    @pytest.mark.unit
    def test_filter_unavailable_high_risk_blocks(self, capsys):
        mock_ft = MagicMock(return_value=None)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_response": {"output": "SSN: 123-45-6789"},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["continue"] is False

    @pytest.mark.unit
    def test_sensitive_output_uses_replacement_not_stop_reason(self, capsys):
        """Sensitive output should be replaced, not echoed through stopReason."""
        large_output = "line with account number 634922034\n" * 30
        redacted = large_output.replace("634922034", "[ACCOUNT_REDACTED]")
        data = {
            "changed": True,
            "redacted": redacted,
            "spans": [
                {"entity_group": "account_number", "score": 0.95,
                 "word": "634922034", "start": 0, "end": 9},
            ],
        }
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {
            "tool_name": "Bash",
            "tool_response": {"output": large_output},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        output = resp["hookSpecificOutput"]["updatedToolOutput"]
        assert "[ACCOUNT_REDACTED]" in output
        assert "634922034" not in output
        assert "stopReason" not in resp
        assert "634922034" not in resp["hookSpecificOutput"]["additionalContext"]
