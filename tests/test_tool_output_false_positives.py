"""
Integration tests for handle_tool_output false positives.

Focuses on real-world scenarios where the PostToolUse hook
incorrectly blocks or over-redacts:
- Native read tools (Read, view) with trusted paths
- Metadata commands skipping scan correctly
- Dict and string tool_response parsing
- Degraded mode behavior
"""
import unittest
from pathlib import Path

_HOME = str(Path.home())
from unittest.mock import patch

from privacy_router.hook_models import (
    HookAction,
    RiskLevel,
    SpanLike,
)
from privacy_router.hook_policy import FilterScanResult
from privacy_router.hook_runner import handle_tool_output


def _make_scan(*, original="sample output", redacted="sample output", spans=None, changed=False):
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
        spans=[SpanLike(entity_group="private_email", score=1.0, word="john@example.com", start=6, end=22)],
        changed=True,
    )


@patch("privacy_router.hook_runner.audit_decision")
class ToolOutputFalsePositiveTests(unittest.TestCase):
    """Integration tests for handle_tool_output false positive scenarios."""

    # ===== METADATA COMMAND SKIP =====

    def test_ls_output_skips_scan(self, _audit):
        """ls output should be skipped entirely — contains usernames that NER misidentifies."""
        result = handle_tool_output({
            "tool_name": "Bash",
            "tool_input": {"command": f"ls -la {_HOME}"},
            "tool_response": "-rw-r--r-- 1 jack jack 4096 May 10 10:30 file.txt",
        })
        self.assertEqual(result, {})

    def test_git_log_output_skips_scan(self, _audit):
        """git log output contains author names/emails — should be skipped."""
        result = handle_tool_output({
            "tool_name": "Bash",
            "tool_input": {"command": "git log --oneline"},
            "tool_response": "abc1234 John Doe - Fix login (2026-05-10)",
        })
        self.assertEqual(result, {})

    def test_git_status_output_skips_scan(self, _audit):
        """git status output should be skipped."""
        result = handle_tool_output({
            "tool_name": "Bash",
            "tool_input": {"command": "git status"},
            "tool_response": "On branch main\nnothing to commit, working tree clean",
        })
        self.assertEqual(result, {})

    def test_pip_list_output_skips_scan(self, _audit):
        """pip list output should be skipped."""
        result = handle_tool_output({
            "tool_name": "Bash",
            "tool_input": {"command": "pip list"},
            "tool_response": "Package    Version\n---------- -------\nrequests   2.31.0",
        })
        self.assertEqual(result, {})

    def test_docker_ps_output_skips_scan(self, _audit):
        """docker ps output should be skipped."""
        result = handle_tool_output({
            "tool_name": "Bash",
            "tool_input": {"command": "docker ps"},
            "tool_response": "CONTAINER ID   IMAGE   STATUS\nabc123  nginx  Up 2 hours",
        })
        self.assertEqual(result, {})

    # ===== NATIVE READ TRUSTED PATH =====

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_native_read_codex_skill_allowed(self, _scan, _audit):
        """Reading a Codex skill file should be allowed even with PII in examples."""
        result = handle_tool_output({
            "tool_name": "Read",
            "tool_input": {"file_path": str(Path.home() / ".codex" / "skills" / "email-skill.md")},
            "tool_response": "Email john@example.com for demo",
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_native_read_openclaw_workspace_allowed(self, _scan, _audit):
        """Reading an OpenClaw workspace file should be allowed."""
        result = handle_tool_output({
            "tool_name": "Read",
            "tool_input": {"path": str(Path.home() / ".openclaw" / "workspace" / "config.yaml")},
            "tool_response": "contact: john@example.com",
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_native_read_privacy_filter_docs_allowed(self, _scan, _audit):
        """Reading privacy-filter's own docs should be allowed."""
        from privacy_router.hook_policy import REPO_ROOT
        result = handle_tool_output({
            "tool_name": "Read",
            "tool_input": {"path": str(REPO_ROOT / "docs" / "example.md")},
            "tool_response": "Example: john@example.com",
        })
        self.assertEqual(result, {})

    # ===== TOOL_RESPONSE PARSING =====

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_dict_tool_response_output_key(self, _scan, _audit):
        """Dict tool_response with 'output' key extracts content correctly."""
        result = handle_tool_output({
            "tool_name": "some_tool",
            "tool_response": {"output": "sample output"},
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_dict_tool_response_fallback_to_json(self, _scan, _audit):
        """Dict tool_response without content/output keys falls back to JSON dump."""
        result = handle_tool_output({
            "tool_name": "some_tool",
            "tool_response": {"key": "value", "data": [1, 2, 3]},
        })
        self.assertEqual(result, {})

    def test_none_tool_response_handled(self, _audit):
        """None tool_response should be handled gracefully."""
        result = handle_tool_output({
            "tool_name": "some_tool",
            "tool_response": None,
        })
        # str(None) = "None" — not empty, but should not crash
        self.assertIsInstance(result, dict)

    # ===== BOUNDED READ WITH LOW-RISK =====

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_cat_output_with_email_redacted_not_blocked(self, _scan, _audit):
        """cat output with email should be REDACTED, not blocked."""
        result = handle_tool_output({
            "tool_name": "cat notes.txt",
            "tool_input": {"command": "cat notes.txt"},
            "tool_response": "Email john@example.com",
        })
        # Should have hookSpecificOutput (redacted), not continue: false (blocked)
        self.assertIn("hookSpecificOutput", result)
        self.assertNotIn("continue", result)
        ctx = result["hookSpecificOutput"]["additionalContext"]
        self.assertIn("[PRIVATE_EMAIL]", ctx)

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_head_output_with_email_redacted_not_blocked(self, _scan, _audit):
        """head output with email should be REDACTED, not blocked."""
        result = handle_tool_output({
            "tool_name": "head",
            "tool_input": {"command": "head -n 10 contacts.txt"},
            "tool_response": "Email john@example.com",
        })
        self.assertIn("hookSpecificOutput", result)
        self.assertNotIn("continue", result)

    # ===== NO COMMAND FALLBACK =====

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_no_command_no_tool_input_still_works(self, _scan, _audit):
        """When no command or tool_input, should still scan content."""
        result = handle_tool_output({
            "tool_name": "CustomTool",
            "tool_response": "some output data",
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_string_tool_input_used_as_command(self, _scan, _audit):
        """String tool_input should be used as command."""
        result = handle_tool_output({
            "tool_name": "Bash",
            "tool_input": "echo hello",
            "tool_response": "Email john@example.com",
        })
        # echo is a write command, so it goes through the default redaction path
        self.assertIn("hookSpecificOutput", result)


if __name__ == "__main__":
    unittest.main()
