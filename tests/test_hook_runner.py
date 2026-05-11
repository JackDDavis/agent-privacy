"""Tests for privacy_router.hook_runner.py — the Claude Code hook entry point."""
import json
import os
import sys
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from privacy_router.hook_models import (
    HookAction,
    HandoffRequest,
    LocalAgentConfig,
    MinimalSafeResult,
    RiskLevel,
    SpanLike,
)
from privacy_router.hook_policy import FilterScanResult, PolicyDecision
from privacy_router.hook_runner import (
    CHOICE_BLOCK_MSG,
    DEGRADED_BASH_MSG,
    DEGRADED_PROMPT_MSG,
    HANDOFF_FAILED_MSG,
    _detect_prefix,
    _format_handoff_result,
    _structural_risky_match,
    _is_metadata_command,
    handle_pre_bash,
    handle_prompt,
    handle_tool_output,
)


def _make_scan(
    *,
    original="sample output",
    redacted="sample output",
    spans=None,
    changed=False,
):
    return FilterScanResult(
        original=original,
        redacted=redacted,
        spans=spans or [],
        changed=changed,
        safe_path_ranges=[],
        url_replacements=[],
    )


def _clean_scan():
    return _make_scan()


def _low_risk_scan():
    return _make_scan(
        original="Email john@example.com",
        redacted="Email [PRIVATE_EMAIL]",
        spans=[
            SpanLike(
                entity_group="private_email",
                score=1.0,
                word="john@example.com",
                start=6,
                end=22,
            )
        ],
        changed=True,
    )


def _high_risk_scan():
    return _make_scan(
        original="The secret is abc123",
        redacted="The [SECRET]",
        spans=[
            SpanLike(
                entity_group="secret",
                score=1.0,
                word="abc123",
                start=14,
                end=20,
            )
        ],
        changed=True,
    )


_DEFAULT_AGENT_CONFIG = LocalAgentConfig(
    command=["openclaw", "agent", "--agent", "main"],
    message_flag="--message",
    use_json=True,
    timeout=45,
)


class TestDetectPrefix(unittest.TestCase):
    def test_allow_prefix(self):
        action, text = _detect_prefix("[allow] foo")
        self.assertEqual(action, "allow")
        self.assertEqual(text, "foo")

    def test_redact_prefix_case_insensitive(self):
        action, text = _detect_prefix("[REDACT] bar")
        self.assertEqual(action, "redact")
        self.assertEqual(text, "bar")

    def test_handoff_prefix(self):
        action, text = _detect_prefix("[handoff] baz")
        self.assertEqual(action, "handoff")
        self.assertEqual(text, "baz")

    def test_no_prefix(self):
        action, text = _detect_prefix("no prefix")
        self.assertIsNone(action)
        self.assertEqual(text, "no prefix")

    def test_prefix_mid_string_ignored(self):
        action, text = _detect_prefix("some [allow] text")
        self.assertIsNone(action)
        self.assertEqual(text, "some [allow] text")


class TestFormatHandoffResult(unittest.TestCase):
    def test_all_fields(self):
        result = MinimalSafeResult(
            summary="Summary line.",
            actionable="Do this next.",
            withheld="Some info omitted.",
        )
        formatted = _format_handoff_result(result)
        self.assertIn("[LOCAL AGENT RESULT]", formatted)
        self.assertIn("Summary line.", formatted)
        self.assertIn("Do this next.", formatted)
        self.assertIn("Some info omitted.", formatted)
        # Check double-newline separation
        parts = formatted.split("\n\n")
        self.assertEqual(len(parts), 4)

    def test_summary_only(self):
        result = MinimalSafeResult(summary="Just a summary.")
        formatted = _format_handoff_result(result)
        self.assertEqual(formatted, "[LOCAL AGENT RESULT]\n\nJust a summary.")


# ======================================================================
# handle_prompt tests
# ======================================================================


@patch("privacy_router.hook_runner.audit_decision")
@patch("privacy_router.hook_runner.load_local_agent_config", return_value=_DEFAULT_AGENT_CONFIG)
class TestHandlePrompt(unittest.TestCase):
    def test_empty_prompt(self, _cfg, _audit):
        result = handle_prompt({"prompt": ""})
        self.assertEqual(result, {})

    def test_allow_prefix_returns_original_prompt_without_prefix(self, _cfg, _audit):
        result = handle_prompt({"prompt": "[allow] my secret is abc123"})
        self.assertIn("hookSpecificOutput", result)
        self.assertEqual(result["hookSpecificOutput"]["additionalContext"], "my secret is abc123")
        _audit.assert_called_once()
        call_args = _audit.call_args
        self.assertEqual(call_args[0][0], "prompt")
        decision = call_args[0][1]
        self.assertEqual(decision.matched_policy, "prompt_explicit_allow")

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_clean_prompt_allowed(self, _scan, _cfg, _audit):
        result = handle_prompt({"prompt": "Summarize the plan."})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_low_risk_auto_redact(self, _scan, _cfg, _audit):
        result = handle_prompt({"prompt": "Email john@example.com"})
        self.assertIn("hookSpecificOutput", result)
        submit = result["hookSpecificOutput"]["additionalContext"]
        self.assertIn("[PRIVATE_EMAIL]", submit)
        self.assertNotIn("john@example.com", submit)

    @patch("privacy_router.hook_runner.scan_text", return_value=_high_risk_scan())
    def test_high_risk_no_prefix_choice_block(self, _scan, _cfg, _audit):
        result = handle_prompt({"prompt": "The secret is abc123"})
        self.assertFalse(result.get("continue", True))
        self.assertEqual(result["stopReason"], CHOICE_BLOCK_MSG)

    @patch("privacy_router.hook_runner._store_pending_prompt")
    @patch("privacy_router.hook_runner.scan_text", return_value=_high_risk_scan())
    def test_high_risk_no_prefix_stores_pending_prompt(self, _scan, _store, _cfg, _audit):
        handle_prompt({"prompt": "The secret is abc123"})
        _store.assert_called_once_with("The secret is abc123")

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_redact_prefix_low_risk_force_redact(self, _scan, _cfg, _audit):
        result = handle_prompt({"prompt": "[redact] Email john@example.com"})
        self.assertIn("hookSpecificOutput", result)
        submit = result["hookSpecificOutput"]["additionalContext"]
        self.assertIn("[PRIVATE_EMAIL]", submit)

    @patch("privacy_router.hook_runner.route_handoff", return_value="Summary: Agent handled it.")
    @patch("privacy_router.hook_runner.scan_text", return_value=_high_risk_scan())
    def test_redact_prefix_high_risk_upgrades_to_handoff(self, _scan, _route, _cfg, _audit):
        """FR-017: [redact] on high-risk content upgrades to handoff."""
        result = handle_prompt({"prompt": "[redact] The secret is abc123"})
        self.assertFalse(result.get("continue", True))
        self.assertIn("[LOCAL AGENT RESULT]", result["stopReason"])
        _route.assert_called_once()

    @patch("privacy_router.hook_runner.route_handoff", return_value="Summary: Done locally.")
    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_handoff_prefix_executes_handoff(self, _scan, _route, _cfg, _audit):
        result = handle_prompt({"prompt": "[handoff] Email john@example.com"})
        self.assertFalse(result.get("continue", True))
        self.assertIn("[LOCAL AGENT RESULT]", result["stopReason"])
        _route.assert_called_once()

    @patch("privacy_router.hook_runner.route_handoff", return_value="Summary: Done locally.")
    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_handoff_prefix_executes_even_for_clean_prompt(self, _scan, _route, _cfg, _audit):
        result = handle_prompt({"prompt": "[handoff] Summarize the plan."})
        self.assertFalse(result.get("continue", True))
        self.assertIn("[LOCAL AGENT RESULT]", result["stopReason"])
        _route.assert_called_once()

    @patch("privacy_router.hook_runner.route_handoff", side_effect=RuntimeError("agent down"))
    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_handoff_failure_blocks(self, _scan, _route, _cfg, _audit):
        result = handle_prompt({"prompt": "[handoff] Email john@example.com"})
        self.assertFalse(result.get("continue", True))
        self.assertEqual(result["stopReason"], HANDOFF_FAILED_MSG)

    @patch("privacy_router.hook_runner._load_pending_prompt", return_value="account number: 634922034")
    def test_bare_allow_reuses_pending_prompt(self, _pending, _cfg, _audit):
        result = handle_prompt({"prompt": "allow"})
        self.assertIn("hookSpecificOutput", result)
        self.assertEqual(result["hookSpecificOutput"]["additionalContext"], "account number: 634922034")

    @patch("privacy_router.hook_runner._load_pending_prompt", return_value="Email john@example.com")
    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_bare_redact_reuses_pending_prompt(self, _scan, _pending, _cfg, _audit):
        result = handle_prompt({"prompt": "redact"})
        self.assertIn("hookSpecificOutput", result)
        self.assertIn("[PRIVATE_EMAIL]", result["hookSpecificOutput"]["additionalContext"])

    @patch("privacy_router.hook_runner.scan_text", side_effect=Exception("unreachable"))
    def test_degraded_blocks(self, _scan, _cfg, _audit):
        result = handle_prompt({"prompt": "Email john@example.com"})
        self.assertFalse(result.get("continue", True))
        self.assertEqual(result["stopReason"], DEGRADED_PROMPT_MSG)

    @patch("privacy_router.hook_runner.scan_text", side_effect=Exception("connection error"))
    def test_scan_error_blocks(self, _scan, _cfg, _audit):
        result = handle_prompt({"prompt": "Email john@example.com"})
        self.assertFalse(result.get("continue", True))
        self.assertEqual(result["stopReason"], DEGRADED_PROMPT_MSG)

    @patch("privacy_router.hook_runner.should_skip_prompt_scan", return_value=True)
    def test_resume_prompt_skipped(self, _skip, _cfg, _audit):
        result = handle_prompt({"prompt": "resume session abc123-def456"})
        self.assertEqual(result, {})


# ======================================================================
# handle_tool_output tests
# ======================================================================


@patch("privacy_router.hook_runner.audit_decision")
class TestHandleToolOutput(unittest.TestCase):
    def test_empty_content(self, _audit):
        result = handle_tool_output({"tool_name": "cat", "tool_response": ""})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_clean_output_allowed(self, _scan, _audit):
        result = handle_tool_output({
            "tool_name": "cat readme.md",
            "tool_response": "sample output",
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_pii_in_output_redacted(self, _scan, _audit):
        result = handle_tool_output({
            "tool_name": "python -m pytest tests/",
            "tool_response": "Email john@example.com",
        })
        self.assertIn("hookSpecificOutput", result)
        ctx = result["hookSpecificOutput"]["additionalContext"]
        self.assertIn("PRIVACY FILTER", ctx)
        self.assertIn("[PRIVATE_EMAIL]", ctx)

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_native_read_low_risk_output_redacted(self, _scan, _audit):
        result = handle_tool_output({
            "tool_name": "Read",
            "tool_input": {"file_path": "/tmp/contact.txt"},
            "tool_response": "Email john@example.com",
        })
        self.assertIn("hookSpecificOutput", result)
        ctx = result["hookSpecificOutput"]["additionalContext"]
        self.assertIn("PRIVACY FILTER", ctx)
        self.assertIn("[PRIVATE_EMAIL]", ctx)

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_native_read_trusted_path_allowed(self, _scan, _audit):
        result = handle_tool_output({
            "tool_name": "Read",
            "tool_input": {"file_path": str(Path.home() / ".codex" / "skills" / "example-skill.md")},
            "tool_response": "Email john@example.com",
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.route_handoff", return_value="Summary: Handled.")
    @patch("privacy_router.hook_runner.scan_text", return_value=_high_risk_scan())
    def test_high_risk_output_handoff(self, _scan, _route, _audit):
        result = handle_tool_output({
            "tool_name": "echo test",
            "tool_response": "The secret is abc123",
        })
        self.assertFalse(result.get("continue", True))
        self.assertIn("routed to the local private agent", result["stopReason"])
        _route.assert_called_once()

    @patch("privacy_router.hook_runner.scan_text", side_effect=Exception("unreachable"))
    def test_degraded_warns_default_command(self, _scan, _audit):
        """Degraded mode is fail-open: returns warning context, not a stop."""
        result = handle_tool_output({
            "tool_name": "echo hello",
            "tool_response": "some content",
        })
        self.assertIn("hookSpecificOutput", result)
        self.assertIn("DEGRADED", result["hookSpecificOutput"]["additionalContext"])

    @patch("privacy_router.hook_runner.scan_text", side_effect=Exception("unreachable"))
    def test_degraded_allows_verification_command(self, _scan, _audit):
        """Verification commands in degraded mode also get warning."""
        result = handle_tool_output({
            "tool_name": "python -m pytest tests/",
            "tool_response": "test output",
        })
        self.assertIn("hookSpecificOutput", result)

    def test_dict_tool_response_content_key(self, _audit):
        """Extracts content from dict tool_response."""
        with patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan()):
            result = handle_tool_output({
                "tool_name": "some_tool",
                "tool_response": {"content": "sample output"},
            })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", side_effect=Exception("timeout"))
    def test_scan_error_warns_default(self, _scan, _audit):
        """Scan failure is fail-open: returns warning context, not a stop."""
        result = handle_tool_output({
            "tool_name": "echo hello",
            "tool_response": "data",
        })
        self.assertIn("hookSpecificOutput", result)
        self.assertIn("DEGRADED", result["hookSpecificOutput"]["additionalContext"])


# ======================================================================
# handle_pre_bash tests
# ======================================================================


@patch("privacy_router.hook_runner.audit_decision")
@patch("privacy_router.hook_runner.load_local_agent_config", return_value=_DEFAULT_AGENT_CONFIG)
class TestHandlePreBash(unittest.TestCase):
    def test_empty_command(self, _cfg, _audit):
        result = handle_pre_bash({"tool_input": {"command": ""}})
        self.assertEqual(result, {})

    def test_verification_command_exempt(self, _cfg, _audit):
        result = handle_pre_bash({"tool_input": {"command": "python -m pytest tests/"}})
        self.assertEqual(result, {})

    def test_verification_command_exempt_with_wrapper(self, _cfg, _audit):
        with patch.dict(os.environ, {"PRIVACY_COMMAND_WRAPPERS": "rtk"}):
            result = handle_pre_bash({"tool_input": {"command": "rtk python -m pytest tests/"}})
        self.assertEqual(result, {})

    def test_openclaw_control_exempt(self, _cfg, _audit):
        result = handle_pre_bash({"tool_input": {"command": "openclaw doctor"}})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.route_handoff", return_value="Summary: Found secrets.")
    def test_secret_search_intercepted(self, _route, _cfg, _audit):
        result = handle_pre_bash({
            "tool_input": {"command": "rg secret /home/jack/project"},
        })
        self.assertFalse(result.get("continue", True))
        self.assertIn("[LOCAL EXEC]", result["stopReason"])
        _route.assert_called_once()

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_normal_command_no_pii_passes(self, _scan, _cfg, _audit):
        result = handle_pre_bash({
            "tool_input": {"command": "ls -la"},
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.route_handoff", return_value="Summary: Found secrets.")
    def test_degraded_structural_match_intercepted_before_scan(self, _route, _cfg, _audit):
        """Structural risky match is caught in the cheap-check step — scan never runs."""
        result = handle_pre_bash({
            "tool_input": {"command": "grep -r password /etc/"},
        })
        self.assertFalse(result.get("continue", True))
        self.assertIn("[LOCAL EXEC]", result["stopReason"])
        _route.assert_called_once()

    @patch("privacy_router.hook_runner.scan_text", side_effect=Exception("unreachable"))
    def test_degraded_no_structural_match_passes(self, _scan, _cfg, _audit):
        result = handle_pre_bash({
            "tool_input": {"command": "ls -la"},
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.route_handoff", side_effect=RuntimeError("agent down"))
    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_agent_failure_blocks(self, _scan, _route, _cfg, _audit):
        result = handle_pre_bash({
            "tool_input": {"command": "rg secret /home/jack/project"},
        })
        self.assertFalse(result.get("continue", True))
        self.assertEqual(result["stopReason"], HANDOFF_FAILED_MSG)

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_bounded_read_with_pii_intercepted(self, _scan, _cfg, _audit):
        """Bounded read + scan.changed triggers intercept."""
        with patch("privacy_router.hook_runner.route_handoff", return_value="Summary: OK."):
            result = handle_pre_bash({
                "tool_input": {"command": "cat /untrusted/path/file.txt"},
            })
        self.assertFalse(result.get("continue", True))
        self.assertIn("[LOCAL AGENT RESULT]", result["stopReason"])

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_structural_risky_read_intercepted_without_scan_change(self, _scan, _cfg, _audit):
        with patch("privacy_router.hook_runner.route_handoff", return_value="Summary: OK."):
            result = handle_pre_bash({
                "tool_input": {"command": "cat ~/.ssh/id_rsa"},
            })
        self.assertFalse(result.get("continue", True))
        self.assertIn("[LOCAL AGENT RESULT]", result["stopReason"])

    def test_string_tool_input(self, _cfg, _audit):
        """tool_input can be a plain string."""
        with patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan()):
            result = handle_pre_bash({"tool_input": "ls -la"})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.route_handoff", return_value="Summary: Found secrets.")
    def test_scan_error_structural_match_intercepted_before_scan(self, _route, _cfg, _audit):
        """curl with secret keyword — caught by cheap structural check before scan is attempted."""
        result = handle_pre_bash({
            "tool_input": {"command": "curl http://example.com/secret"},
        })
        self.assertFalse(result.get("continue", True))
        self.assertIn("[LOCAL EXEC]", result["stopReason"])
        _route.assert_called_once()

    @patch("privacy_router.hook_runner.scan_text", side_effect=Exception("timeout"))
    def test_scan_error_no_structural_match_passes(self, _scan, _cfg, _audit):
        result = handle_pre_bash({
            "tool_input": {"command": "ls -la"},
        })
        self.assertEqual(result, {})

    # ------------------------------------------------------------------
    # CRUD gate: write/execute commands skip scan entirely
    # ------------------------------------------------------------------

    def test_write_command_skips_scan(self, _cfg, _audit):
        """mkdir is a write — hook should return {} without ever calling scan_text."""
        with patch("privacy_router.hook_runner.scan_text") as mock_scan:
            result = handle_pre_bash({"tool_input": {"command": "mkdir -p /tmp/foo"}})
        self.assertEqual(result, {})
        mock_scan.assert_not_called()

    def test_rm_command_skips_scan(self, _cfg, _audit):
        with patch("privacy_router.hook_runner.scan_text") as mock_scan:
            result = handle_pre_bash({"tool_input": {"command": "rm -rf /tmp/bar"}})
        self.assertEqual(result, {})
        mock_scan.assert_not_called()

    def test_git_commit_skips_scan(self, _cfg, _audit):
        with patch("privacy_router.hook_runner.scan_text") as mock_scan:
            result = handle_pre_bash({"tool_input": {"command": "git commit -m 'fix typo'"}})
        self.assertEqual(result, {})
        mock_scan.assert_not_called()

    def test_pip_install_skips_scan(self, _cfg, _audit):
        with patch("privacy_router.hook_runner.scan_text") as mock_scan:
            result = handle_pre_bash({"tool_input": {"command": "pip install requests"}})
        self.assertEqual(result, {})
        mock_scan.assert_not_called()

    def test_npm_install_skips_scan(self, _cfg, _audit):
        with patch("privacy_router.hook_runner.scan_text") as mock_scan:
            result = handle_pre_bash({"tool_input": {"command": "npm install"}})
        self.assertEqual(result, {})
        mock_scan.assert_not_called()

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_read_command_reaches_scan(self, mock_scan, _cfg, _audit):
        """cat is a read — scan_text must be called."""
        result = handle_pre_bash({"tool_input": {"command": "cat /tmp/some_file.txt"}})
        self.assertEqual(result, {})
        mock_scan.assert_called_once()

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_grep_clean_reaches_scan_and_passes(self, mock_scan, _cfg, _audit):
        """grep (not a secret search) is a read — reaches scan, passes if clean."""
        result = handle_pre_bash({"tool_input": {"command": "grep TODO /home/jack/project/main.py"}})
        self.assertEqual(result, {})
        mock_scan.assert_called_once()

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_sed_without_i_reaches_scan(self, mock_scan, _cfg, _audit):
        """sed without -i is a read — reaches scan."""
        result = handle_pre_bash({"tool_input": {"command": "sed 's/foo/bar/' file.txt"}})
        self.assertEqual(result, {})
        mock_scan.assert_called_once()

    def test_sed_with_i_skips_scan(self, _cfg, _audit):
        """sed -i is an in-place write — skips scan."""
        with patch("privacy_router.hook_runner.scan_text") as mock_scan:
            result = handle_pre_bash({"tool_input": {"command": "sed -i 's/foo/bar/' file.txt"}})
        self.assertEqual(result, {})
        mock_scan.assert_not_called()


# ======================================================================
# _structural_risky_match tests
# ======================================================================


class TestIsMetadataCommand(unittest.TestCase):
    def test_ls_is_metadata(self):
        self.assertTrue(_is_metadata_command("ls -la /foo"))

    def test_rtk_ls_is_metadata_when_configured(self):
        with patch.dict(os.environ, {"PRIVACY_COMMAND_WRAPPERS": "rtk"}):
            self.assertTrue(_is_metadata_command("rtk ls -la /foo"))

    def test_git_log_is_metadata(self):
        self.assertTrue(_is_metadata_command("git log --oneline"))

    def test_grep_is_not_metadata(self):
        self.assertFalse(_is_metadata_command("grep password /etc/shadow"))

    def test_cat_is_not_metadata(self):
        self.assertFalse(_is_metadata_command("cat /etc/passwd"))


class TestStructuralRiskyMatch(unittest.TestCase):
    def test_rg_secrets_plural_matches(self):
        self.assertTrue(_structural_risky_match("rg secrets /path"))

    def test_grep_tokens_plural_matches(self):
        self.assertTrue(_structural_risky_match("grep tokens /path"))

    def test_rg_secret_matches(self):
        self.assertTrue(_structural_risky_match("rg secret /path"))

    def test_grep_password_matches(self):
        self.assertTrue(_structural_risky_match("grep -r password /etc/"))

    def test_cat_env_matches(self):
        self.assertTrue(_structural_risky_match("cat /app/.env"))

    def test_cat_ssh_private_key_matches(self):
        self.assertTrue(_structural_risky_match("cat ~/.ssh/id_rsa"))

    def test_curl_token_matches(self):
        self.assertTrue(_structural_risky_match("curl http://example.com?token=x"))

    def test_ls_does_not_match(self):
        self.assertFalse(_structural_risky_match("ls -la"))

    def test_cat_readme_does_not_match(self):
        self.assertFalse(_structural_risky_match("cat README.md"))


# ======================================================================
# classify_crud_operation tests
# ======================================================================


class TestClassifyCrudOperation(unittest.TestCase):
    """Unit tests for classify_crud_operation in hook_policy."""

    def setUp(self):
        from privacy_router.hook_policy import classify_crud_operation
        self.classify = classify_crud_operation

    # --- read ---

    def test_cat_is_read(self):
        self.assertEqual(self.classify("cat /tmp/file.txt"), "read")

    def test_head_is_read(self):
        self.assertEqual(self.classify("head -n 20 file.txt"), "read")

    def test_tail_is_read(self):
        self.assertEqual(self.classify("tail -f /var/log/syslog"), "read")

    def test_grep_is_read(self):
        self.assertEqual(self.classify("grep TODO main.py"), "read")

    def test_rg_is_read(self):
        self.assertEqual(self.classify("rg FIXME src/"), "read")

    def test_awk_is_read(self):
        self.assertEqual(self.classify("awk '{print $1}' file.txt"), "read")

    def test_jq_is_read(self):
        self.assertEqual(self.classify("jq '.name' data.json"), "read")

    def test_diff_is_read(self):
        self.assertEqual(self.classify("diff a.txt b.txt"), "read")

    def test_wc_is_read(self):
        self.assertEqual(self.classify("wc -l file.txt"), "read")

    def test_cut_is_read(self):
        self.assertEqual(self.classify("cut -d, -f1 data.csv"), "read")

    def test_sort_is_read(self):
        self.assertEqual(self.classify("sort names.txt"), "read")

    def test_uniq_is_read(self):
        self.assertEqual(self.classify("uniq -c data.txt"), "read")

    def test_sed_no_i_is_read(self):
        self.assertEqual(self.classify("sed 's/foo/bar/' file.txt"), "read")

    def test_rtk_wrapped_cat_is_read(self):
        with patch.dict(os.environ, {"PRIVACY_COMMAND_WRAPPERS": "rtk"}):
            self.assertEqual(self.classify("rtk cat /tmp/file.txt"), "read")

    # --- write ---

    def test_mkdir_is_write(self):
        self.assertEqual(self.classify("mkdir -p /tmp/foo"), "write")

    def test_rm_is_write(self):
        self.assertEqual(self.classify("rm -rf /tmp/bar"), "write")

    def test_rmdir_is_write(self):
        self.assertEqual(self.classify("rmdir /tmp/empty"), "write")

    def test_touch_is_write(self):
        self.assertEqual(self.classify("touch newfile.txt"), "write")

    def test_mv_is_write(self):
        self.assertEqual(self.classify("mv old.txt new.txt"), "write")

    def test_cp_is_write(self):
        self.assertEqual(self.classify("cp src.txt dst.txt"), "write")

    def test_chmod_is_write(self):
        self.assertEqual(self.classify("chmod 644 file.txt"), "write")

    def test_chown_is_write(self):
        self.assertEqual(self.classify("chown jack:jack file.txt"), "write")

    def test_echo_is_write(self):
        self.assertEqual(self.classify("echo 'hello' > output.txt"), "write")

    def test_git_commit_is_write(self):
        self.assertEqual(self.classify("git commit -m 'fix'"), "write")

    def test_git_push_is_write(self):
        self.assertEqual(self.classify("git push origin main"), "write")

    def test_git_add_is_write(self):
        self.assertEqual(self.classify("git add ."), "write")

    def test_pip_install_is_write(self):
        self.assertEqual(self.classify("pip install requests"), "write")

    def test_npm_install_is_write(self):
        self.assertEqual(self.classify("npm install"), "write")

    def test_sed_with_i_is_write(self):
        self.assertEqual(self.classify("sed -i 's/foo/bar/' file.txt"), "write")

    def test_sed_with_i_inline_is_write(self):
        self.assertEqual(self.classify("sed -i'' 's/foo/bar/' file.txt"), "write")

    # --- execute ---

    def test_python_script_is_execute(self):
        self.assertEqual(self.classify("python script.py"), "execute")

    def test_pytest_is_execute(self):
        self.assertEqual(self.classify("pytest tests/"), "execute")

    def test_node_is_execute(self):
        self.assertEqual(self.classify("node app.js"), "execute")

    # --- unknown (conservative) ---

    def test_unknown_command_is_unknown(self):
        self.assertEqual(self.classify("zoxide query foo"), "unknown")

    def test_empty_command_is_unknown(self):
        self.assertEqual(self.classify(""), "unknown")

    def test_only_whitespace_is_unknown(self):
        self.assertEqual(self.classify("   "), "unknown")


if __name__ == "__main__":
    unittest.main()
