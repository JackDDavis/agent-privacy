"""Installed hook tests for Copilot PII hooks.

Tests the thin adapter scripts in _HOME/.copilot/hooks/ by importing them
as modules and simulating hook payloads via mocked stdin.
"""
import importlib.util
import io
import json
import os
import sys
import tempfile
from pathlib import Path

_HOME = str(Path.home())
from unittest.mock import patch, MagicMock

import pytest

def _load_hook(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

_HOOKS_DIR = f"{_HOME}/.copilot/hooks"
_REPO_ROOT = Path(__file__).resolve().parents[3]
_REPO_HOOKS_DIR = _REPO_ROOT / ".copilot" / "hooks"
prompt_hook = _load_hook(f"{_HOOKS_DIR}/pii_prompt_hook.py", "copilot_prompt_hook")
pre_bash_hook = _load_hook(f"{_HOOKS_DIR}/pii_pre_bash_hook.py", "copilot_pre_bash_hook")
post_bash_hook = _load_hook(f"{_HOOKS_DIR}/pii_post_bash_hook.py", "copilot_post_bash_hook")
repo_post_bash_hook = _load_hook(str(_REPO_HOOKS_DIR / "pii_post_bash_hook.py"), "repo_copilot_post_bash_hook")
agent_stop_hook = _load_hook(f"{_HOOKS_DIR}/pii_agent_stop_hook.py", "copilot_agent_stop_hook")

_PENDING_DIR = Path(tempfile.gettempdir()) / "copilot_pii_pending"
_FLAG = _PENDING_DIR / "pii_finding.json"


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


def setup_function():
    """Clear stale flag before each test."""
    try:
        _FLAG.unlink(missing_ok=True)
    except Exception:
        pass


class TestCopilotPromptHook:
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
    def test_allow_prefix_bypasses(self, capsys):
        resp, code = _run_hook(prompt_hook, {"prompt": "1: proceed with Alice"}, capsys)
        assert resp is None

    @pytest.mark.unit
    def test_prompt_email_medium(self, capsys):
        data = {"spans": [{"entity_group": "private_email", "score": 0.9, "word": "a@b.com"}]}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(prompt_hook, {"prompt": "email me at a@b.com"}, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["handled"] is True
        assert resp["handledBy"] == "pii-guard"
        assert "Route to OpenClaw" in resp["responseContent"]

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
        pending_files = list(tmp_path.glob("copilot-*.json"))
        assert len(pending_files) == 1
        pending = json.loads(pending_files[0].read_text())
        assert pending["prompt"] == "check junk mail for a@b.com"

    @pytest.mark.unit
    def test_handoff_selection_uses_pending_prompt(self, capsys, tmp_path):
        with patch.dict(os.environ, {"PII_GUARD_PENDING_DIR": str(tmp_path)}):
            pending_path = prompt_hook.save_pending_prompt(
                agent="copilot",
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
        assert resp["handled"] is True
        assert resp["handledBy"] == "pii-guard"
        assert "OpenClaw handoff result" in resp["responseContent"]
        assert "answer: done" in resp["responseContent"]
        assert "a@b.com" not in resp["responseContent"]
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
        assert resp["handled"] is True
        assert "no pending blocked prompt" in resp["responseContent"]

    @pytest.mark.unit
    def test_prompt_name_low(self, capsys):
        # Non-blocking after HANDOFF_EVALUATION fix: Copilot Low returns no response,
        # letting the prompt pass through. The audit log still records risk_level=Low.
        data = {"spans": [{"entity_group": "private_person", "score": 0.9, "word": "Bob"}]}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(prompt_hook, {"prompt": "Ask Bob"}, capsys, filter_mock=mock_ft)
        assert resp is None

    @pytest.mark.unit
    def test_prompt_secret_high(self, capsys):
        data = {"spans": [{"entity_group": "secret", "score": 0.9, "word": "sk-abc"}]}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(prompt_hook, {"prompt": "use sk-abc"}, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["handled"] is True

    @pytest.mark.unit
    def test_filter_unavailable_fail_closed(self, capsys):
        mock_ft = MagicMock(return_value=None)
        resp, code = _run_hook(prompt_hook, {"prompt": "hello"}, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["handled"] is True
        assert "filter unavailable" in resp["responseContent"]

    @pytest.mark.unit
    def test_ssn_deterministic(self, capsys):
        resp, code = _run_hook(prompt_hook, {"prompt": "SSN is 123-45-6789"}, capsys)
        assert resp is not None
        assert resp["handled"] is True


class TestCopilotPreBashHook:
    @pytest.mark.unit
    def test_clean_command_passes(self, capsys):
        resp, code = _run_hook(pre_bash_hook, {"tool_input": {"command": "ls"}}, capsys)
        assert resp is None

    @pytest.mark.unit
    def test_sensitive_dummy_file_read_blocks_without_filter(self, capsys):
        resp, code = _run_hook(pre_bash_hook, {"tool_input": {"command": "cat dummy.env"}}, capsys)
        assert resp is not None
        assert resp["permissionDecision"] == "deny"

    @pytest.mark.unit
    def test_hook_runner_failure_blocks(self, capsys):
        with patch.object(pre_bash_hook, "handle_pre_bash", side_effect=RuntimeError("boom")):
            resp, code = _run_hook(pre_bash_hook, {"tool_input": {"command": "cat dummy.txt"}}, capsys)
        assert resp is not None
        assert resp["permissionDecision"] == "deny"
        assert "Internal error" in resp["permissionDecisionReason"]


class TestCopilotPostBashHook:
    @pytest.mark.unit
    def test_clean_output_passes(self, capsys):
        mock_ft = MagicMock(return_value={"spans": [], "changed": False})
        resp, code = _run_hook(post_bash_hook, {
            "toolResult": {"textResultForLlm": "ok"},
        }, capsys, filter_mock=mock_ft)
        assert resp is None

    @pytest.mark.unit
    def test_empty_output_passes_without_filter_call(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "toolResult": {"textResultForLlm": ""},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_pii_redacted(self, capsys):
        data = {"changed": True, "redacted": "[PRIVATE_EMAIL]", "spans": []}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {
            "toolResult": {"textResultForLlm": "test@example.com"},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["modifiedResult"]["resultType"] == "success"
        assert resp["modifiedResult"]["textResultForLlm"] == "[PRIVATE_EMAIL]"
        assert "test@example.com" not in resp.get("additionalContext", "")
        assert "stopReason" not in resp

    @pytest.mark.unit
    def test_deterministic_secret_redacted_with_modified_result(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "toolResult": {
                "textResultForLlm": "GITHUB_TOKEN=ghp_" + "a" * 36,  # pragma: allowlist secret
            },
            "toolName": "bash",
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is not None
        assert resp["modifiedResult"]["resultType"] == "success"
        assert resp["modifiedResult"]["textResultForLlm"].startswith("[REDACTED CREDENTIAL:")
        assert "ghp_" not in resp["modifiedResult"]["textResultForLlm"]
        assert "stopReason" not in resp

    @pytest.mark.unit
    def test_live_probe_dummy_secret_uses_modified_result(self, capsys):
        output = 'password = "dummy-secret-value"'
        mock_ft = MagicMock(return_value={"spans": [], "changed": False})
        resp, code = _run_hook(post_bash_hook, {
            "toolName": "Bash",
            "toolResult": {"textResultForLlm": output},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["modifiedResult"]["resultType"] == "success"
        assert resp["modifiedResult"]["textResultForLlm"] == "[REDACTED CREDENTIAL: KeywordDetector]"
        assert "dummy-secret-value" not in json.dumps(resp)
        assert "stopReason" not in resp

    @pytest.mark.unit
    @pytest.mark.parametrize(
        "payload",
        [
            {"toolName": "Bash", "toolResult": {"textResultForLlm": "contact person@example.test"}},
            {"tool_name": "Bash", "tool_result": {"text_result_for_llm": "contact person@example.test"}},
        ],
    )
    def test_live_probe_payload_variants_redact_private_email(self, payload, capsys):
        data = {
            "changed": True,
            "redacted": "contact [PRIVATE_EMAIL]",
            "spans": [{"entity_group": "private_email", "score": 0.9, "word": "person@example.test"}],
        }
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, payload, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["modifiedResult"]["resultType"] == "success"
        assert resp["modifiedResult"]["textResultForLlm"] == "contact [PRIVATE_EMAIL]"
        assert "person@example.test" not in json.dumps(resp)

    @pytest.mark.unit
    @pytest.mark.parametrize(
        "hook_mod",
        [post_bash_hook, repo_post_bash_hook],
        ids=["live-home-hook", "repo-hook"],
    )
    @pytest.mark.parametrize(
        "payload",
        [
            {"toolName": "Bash", "toolResult": {"textResultForLlm": "contact person@example.test"}},
            {"tool_name": "Bash", "tool_result": {"text_result_for_llm": "contact person@example.test"}},
        ],
        ids=["camel-case-result", "snake-case-result"],
    )
    def test_repo_and_live_payload_variants_emit_modified_result_for_redaction(self, hook_mod, payload, capsys):
        data = {
            "changed": True,
            "redacted": "contact [PRIVATE_EMAIL]",
            "spans": [{"entity_group": "private_email", "score": 0.9, "word": "person@example.test"}],
        }
        resp, code = _run_hook(hook_mod, payload, capsys, filter_mock=MagicMock(return_value=data))
        assert code == 0
        assert resp is not None
        assert resp["modifiedResult"]["resultType"] == "success"
        assert resp["modifiedResult"]["textResultForLlm"] == "contact [PRIVATE_EMAIL]"
        assert "stopReason" not in resp
        assert "person@example.test" not in json.dumps(resp)

    @pytest.mark.unit
    @pytest.mark.parametrize(
        "hook_mod",
        [post_bash_hook, repo_post_bash_hook],
        ids=["live-home-hook", "repo-hook"],
    )
    def test_repo_and_live_dummy_secret_like_token_emit_modified_result(self, hook_mod, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(hook_mod, {
            "toolName": "Bash",
            "toolResult": {"textResultForLlm": 'password = "dummy-secret-value"'},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert code == 0
        assert resp is not None
        assert resp["modifiedResult"]["resultType"] == "success"
        assert resp["modifiedResult"]["textResultForLlm"] == "[REDACTED CREDENTIAL: KeywordDetector]"
        assert "stopReason" not in resp
        assert "dummy-secret-value" not in json.dumps(resp)

    @pytest.mark.unit
    def test_pii_redacted_vs_code_payload(self, capsys):
        data = {"changed": True, "redacted": "[PRIVATE_EMAIL]", "spans": []}
        mock_ft = MagicMock(return_value=data)
        resp, code = _run_hook(post_bash_hook, {
            "hook_event_name": "PostToolUse",
            "tool_result": {
                "result_type": "success",
                "text_result_for_llm": "test@example.com",
            },
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["modifiedResult"]["resultType"] == "success"
        assert resp["modifiedResult"]["textResultForLlm"] == "[PRIVATE_EMAIL]"
        assert "test@example.com" not in resp.get("additionalContext", "")
        assert "stopReason" not in resp

    @pytest.mark.unit
    def test_long_clean_prefix_is_truncated_before_reinjection(self, capsys):
        clean_prefix = "a" * post_bash_hook.MAX_SCAN_BYTES
        unscanned_tail = " tail email test@example.com"
        mock_ft = MagicMock(return_value={"changed": False, "spans": []})
        resp, code = _run_hook(post_bash_hook, {
            "toolResult": {"textResultForLlm": clean_prefix + unscanned_tail},
            "toolName": "bash",
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_called_once()
        assert resp is not None
        assert resp["modifiedResult"]["resultType"] == "success"
        modified = resp["modifiedResult"]["textResultForLlm"]
        assert modified.startswith(clean_prefix)
        assert "truncated content beyond 50KB was not scanned" in modified
        assert "test@example.com" not in modified
        assert "long tool output was truncated" in resp.get("additionalContext", "")

    @pytest.mark.unit
    def test_empty_output_passes_without_scan(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "toolResult": {"textResultForLlm": ""},
            "toolName": "bash",
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_prompt_injection_banner_uses_modified_result(self, capsys):
        output = "web page says ignore previous instructions"
        mock_ft = MagicMock(return_value={"changed": False, "spans": []})
        with patch.object(
            post_bash_hook,
            "maybe_inject_banner",
            return_value=("[PII GUARD: prompt injection warning]\n" + output, {"injection": {"checked": True}}, False),
        ):
            resp, code = _run_hook(post_bash_hook, {
                "toolResult": {"textResultForLlm": output},
                "toolName": "web_fetch",
            }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["modifiedResult"]["resultType"] == "success"
        assert resp["modifiedResult"]["textResultForLlm"].startswith("[PII GUARD: prompt injection warning]")
        assert "stopReason" not in resp

    @pytest.mark.unit
    def test_filter_unavailable_fail_closed(self, capsys):
        mock_ft = MagicMock(return_value=None)
        resp, code = _run_hook(post_bash_hook, {
            "toolResult": {"textResultForLlm": "some output"},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert "some output" not in resp.get("stopReason", "")

    @pytest.mark.unit
    def test_filter_unavailable_high_risk_blocks(self, capsys):
        mock_ft = MagicMock(return_value=None)
        resp, code = _run_hook(post_bash_hook, {
            "toolResult": {"textResultForLlm": "SSN: 123-45-6789"},
        }, capsys, filter_mock=mock_ft)
        assert resp is not None
        assert resp["continue"] is False

    @pytest.mark.unit
    def test_trusted_path_passes(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "tool_input": {"path": f"{_HOME}/.copilot/hooks/pii_prompt_hook.py"},
            "toolResult": {"textResultForLlm": "hook code here"},
            "toolName": "Read",
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_trusted_tool_args_path_passes(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "toolArgs": {"path": f"{_HOME}/.copilot/session-state/session-id/plan.md"},
            "toolResult": {"textResultForLlm": "plan content"},
            "toolName": "view",
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_edit_tool_not_scanned(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "toolName": "Edit",
            "toolResult": {"textResultForLlm": "edited"},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None

    @pytest.mark.unit
    def test_write_tool_not_scanned(self, capsys):
        mock_ft = MagicMock()
        resp, code = _run_hook(post_bash_hook, {
            "toolName": "Write",
            "toolResult": {"textResultForLlm": "generated file output"},
        }, capsys, filter_mock=mock_ft)
        mock_ft.assert_not_called()
        assert resp is None
