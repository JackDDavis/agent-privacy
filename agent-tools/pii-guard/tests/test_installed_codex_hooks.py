"""Installed hook tests for Codex PII hooks.

Tests the thin adapter scripts in _HOME/.codex/hooks/ by importing them
as modules and simulating hook payloads via mocked stdin.
"""
import importlib.util
import io
import json
import os
import sys
from unittest.mock import patch, MagicMock

from pathlib import Path
_HOME = str(Path.home())

import pytest

# Load Codex hook modules
def _load_hook(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

_HOOKS_DIR = f"{_HOME}/.codex/hooks"
prompt_hook = _load_hook(f"{_HOOKS_DIR}/pii_prompt_hook.py", "codex_prompt_hook")
pre_bash_hook = _load_hook(f"{_HOOKS_DIR}/pii_pre_bash_hook.py", "codex_pre_bash_hook")
post_bash_hook = _load_hook(f"{_HOOKS_DIR}/pii_post_bash_hook.py", "codex_post_bash_hook")


def _run_hook(hook_mod, payload: dict, capsys, filter_mock=None):
    """Run hook with optional filter_text mock applied to the hook module."""
    ctx = patch.object(hook_mod, 'filter_text', filter_mock) if filter_mock is not None else _noop_ctx()
    with ctx:
        with patch("sys.stdin", io.StringIO(json.dumps(payload))):
            code = hook_mod.main()
    out = capsys.readouterr().out.strip()
    return (json.loads(out) if out else None, code)


class _noop_ctx:
    def __enter__(self): return self
    def __exit__(self, *a): pass


# ── Prompt hook tests ────────────────────────────────────────────────────────

class TestCodexPromptHook:
    @pytest.mark.unit
    def test_clean_prompt_passes(self, capsys):
        mock_ft = MagicMock(return_value={"spans": []})
        resp, code = _run_hook(prompt_hook, {"prompt": "hello world"}, capsys, filter_mock=mock_ft)
        assert resp is None
        assert code == 0

    @pytest.mark.unit
    def test_session_resume_passes(self, capsys):
        resp, code = _run_hook(prompt_hook, {"prompt": "resume session abc-123"}, capsys)
        assert resp is None

    @pytest.mark.unit
    def test_prompt_with_email_medium(self, capsys):
        data = {"spans": [{"entity_group": "private_email", "score": 0.9, "word": "a@b.com"}]}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(prompt_hook, {"prompt": "email me at a@b.com"}, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["decision"] == "block"
        assert "Route to OpenClaw" in resp["reason"]

    @pytest.mark.unit
    def test_prompt_with_email_medium_saves_pending_handoff(self, capsys, tmp_path):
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
        pending_files = list(tmp_path.glob("codex-*.json"))
        assert len(pending_files) == 1
        pending = json.loads(pending_files[0].read_text())
        assert pending["prompt"] == "check junk mail for a@b.com"

    @pytest.mark.unit
    def test_handoff_selection_uses_pending_prompt_context(self, capsys, tmp_path):
        with patch.dict(os.environ, {"PII_GUARD_PENDING_DIR": str(tmp_path)}):
            pending_path = prompt_hook.save_pending_prompt(
                agent="codex",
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
    def test_prompt_with_name_low(self, capsys):
        data = {"spans": [{"entity_group": "private_person", "score": 0.9, "word": "Alice"}]}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(prompt_hook, {"prompt": "Ask Alice"}, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert "hookSpecificOutput" in resp
        assert "additionalContext" in resp["hookSpecificOutput"]

    @pytest.mark.unit
    def test_prompt_pronoun_contraction_false_positive_passes(self, capsys):
        prompt = "iit's truly working, commit and push to a branch in the remote repo"
        data = {"original": prompt, "spans": [
            {"entity_group": "private_person", "score": 0.9243, "word": "i", "start": 0, "end": 1},
            {"entity_group": "private_person", "score": 0.9871, "word": "it's", "start": 1, "end": 5},
        ]}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(prompt_hook, {"prompt": prompt}, capsys, filter_mock=mock_ft)
        assert resp is None
        assert code == 0

    @pytest.mark.unit
    def test_prompt_with_secret_high(self, capsys):
        data = {"spans": [{"entity_group": "secret", "score": 0.9, "word": "sk-abc123"}]}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(prompt_hook, {"prompt": "use key sk-abc123"}, capsys, filter_mock=mock_ft)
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


class TestCodexPreBashHook:
    @pytest.mark.unit
    def test_clean_command_passes(self, capsys):
        resp, code = _run_hook(pre_bash_hook, {"tool_input": {"command": "ls -la"}}, capsys)
        assert resp is None

    @pytest.mark.unit
    def test_secret_in_command_blocks(self, capsys):
        resp, code = _run_hook(pre_bash_hook, {
            "tool_input": {"command": "curl 'https://example.com/path?token=abc123'"}
        }, capsys)
        assert resp is not None
        assert resp["decision"] == "block"

    @pytest.mark.unit
    def test_hook_runner_failure_blocks(self, capsys):
        with patch.object(pre_bash_hook, "handle_pre_bash", side_effect=RuntimeError("boom")):
            resp, code = _run_hook(pre_bash_hook, {"tool_input": {"command": "cat dummy.txt"}}, capsys)
        assert resp is not None
        assert resp["decision"] == "block"
        assert "Internal error" in resp["reason"]

    @pytest.mark.unit
    def test_trusted_operational_read_passes(self, capsys):
        resp, code = _run_hook(pre_bash_hook, {
            "tool_input": {
                "command": "rtk sed -n '1,120p' _HOME/agent-tools/pii-guard/PLAN.md"
            }
        }, capsys)
        assert resp is None


class TestCodexPostBashHook:
    @pytest.mark.unit
    def test_clean_output_passes(self, capsys):
        mock_ft = MagicMock(return_value={"spans": [], "changed": False})
        resp, code = _run_hook(post_bash_hook, {"tool_response": {"output": "ok"}}, capsys, filter_mock=mock_ft)
        assert resp is None

    @pytest.mark.unit
    def test_empty_output_passes_without_filter_call(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {"tool_response": {"output": ""}}, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_pii_in_output_redacted(self, capsys):
        data = {"spans": [{"entity_group": "private_email", "score": 0.9}], "changed": True, "redacted": "[PRIVATE_EMAIL]"}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {"tool_response": {"output": "test@example.com"}}, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["decision"] == "block"
        assert "[PRIVATE_EMAIL]" in resp["reason"]

    @pytest.mark.unit
    def test_live_probe_dummy_secret_blocks_with_redacted_feedback(self, capsys):
        output = 'password = "dummy-secret-value"'
        mock_ft = MagicMock(return_value={"spans": [], "changed": False})
        resp, code = _run_hook(post_bash_hook, {
            "toolName": "Bash",
            "tool_response": {"output": output},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["decision"] == "block"
        assert "[REDACTED CREDENTIAL: KeywordDetector]" in resp["reason"]
        assert "dummy-secret-value" not in json.dumps(resp)
        assert "modifiedResult" not in resp
        assert "updatedToolOutput" not in json.dumps(resp)

    @pytest.mark.unit
    @pytest.mark.parametrize(
        "payload",
        [
            {"toolName": "Bash", "tool_response": {"output": "contact person@example.test"}},
            {"tool_name": "Bash", "tool_response": {"stdout": "contact person@example.test"}},
        ],
    )
    def test_live_probe_payload_variants_block_with_private_email_redacted(self, payload, capsys):
        data = {
            "spans": [{"entity_group": "private_email", "score": 0.9, "word": "person@example.test"}],
            "changed": True,
            "redacted": "contact [PRIVATE_EMAIL]",
        }
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, payload, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["decision"] == "block"
        assert "contact [PRIVATE_EMAIL]" in resp["reason"]
        assert "person@example.test" not in json.dumps(resp)

    @pytest.mark.unit
    def test_live_probe_truncation_note_added_to_block_reason(self, capsys):
        output = "x" * (post_bash_hook.MAX_SCAN_BYTES + 1)
        data = {
            "spans": [{"entity_group": "secret", "score": 0.9, "word": "dummy"}],
            "changed": True,
            "redacted": "[SECRET]",
        }
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {
            "tool_response": {"output": output},
        }, capsys, filter_mock=mock_ft)
        assert resp["decision"] == "block"
        assert "truncated content beyond 50KB was not scanned" in resp["reason"]

    @pytest.mark.unit
    def test_filter_unavailable_warns_without_blocking_no_content(self, capsys):
        mock_ft = MagicMock(return_value=None)
        resp, code = _run_hook(post_bash_hook, {"tool_response": {"output": "some output"}}, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert "decision" not in resp
        assert resp["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
        assert "filter unavailable" in resp["hookSpecificOutput"]["additionalContext"]
        assert "some output" not in resp["hookSpecificOutput"]["additionalContext"]

    @pytest.mark.unit
    def test_filter_unavailable_high_risk_blocks(self, capsys):
        mock_ft = MagicMock(return_value=None)
        resp, code = _run_hook(post_bash_hook, {"tool_response": {"output": "SSN: 123-45-6789"}}, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["decision"] == "block"

    @pytest.mark.unit
    def test_trusted_config_read_passes(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "tool_input": {"path": f"{_HOME}/.codex/config.toml"},
            "tool_response": {"output": "some config content"},
            "toolName": "Read",
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_edit_tool_not_scanned(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "toolName": "Edit",
            "tool_response": {"output": "file edited"},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None
