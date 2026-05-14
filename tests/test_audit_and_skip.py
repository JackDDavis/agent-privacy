"""
Tests for audit_decision function and should_skip_prompt_scan edge cases.

The audit trail is critical for debugging false positives in production.
These tests ensure:
1. audit_decision writes valid JSONL entries
2. Entries contain all required fields
3. should_skip_prompt_scan correctly identifies resume prompts
4. Normal prompts are NOT skipped
"""
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from privacy_router.hook_models import (
    HookAction,
    RiskLevel,
)
from privacy_router.hook_policy import (
    PolicyDecision,
    audit_decision,
    should_skip_prompt_scan,
    AUDIT_LOG_PATH,
)


class AuditDecisionTests(unittest.TestCase):
    """Tests for audit_decision function."""

    def setUp(self):
        # Use a temp file for audit log
        self.tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False)
        self.tmp.close()
        self.tmp_path = Path(self.tmp.name)
        self._orig_path = AUDIT_LOG_PATH

    def tearDown(self):
        self.tmp_path.unlink(missing_ok=True)

    @patch("privacy_router.hook_policy.AUDIT_LOG_PATH")
    def test_audit_writes_valid_jsonl(self, mock_path):
        mock_path.__class__ = Path
        mock_path.open = self.tmp_path.open
        decision = PolicyDecision(
            action=HookAction.ALLOW,
            matched_policy="prompt_clean",
            reason="Test reason",
            risk_level=RiskLevel.NONE,
        )
        audit_decision("prompt", decision)
        lines = self.tmp_path.read_text().strip().split("\n")
        self.assertEqual(len(lines), 1)
        entry = json.loads(lines[0])
        self.assertEqual(entry["source"], "prompt")
        self.assertEqual(entry["action"], "allow")
        self.assertEqual(entry["matched_policy"], "prompt_clean")
        self.assertEqual(entry["reason"], "Test reason")
        self.assertIn("timestamp", entry)
        self.assertIn("metadata", entry)
        self.assertEqual(entry["metadata"]["risk_level"], "none")

    @patch("privacy_router.hook_policy.AUDIT_LOG_PATH")
    def test_audit_includes_command(self, mock_path):
        mock_path.__class__ = Path
        mock_path.open = self.tmp_path.open
        decision = PolicyDecision(
            action=HookAction.REDACT,
            matched_policy="verification_output",
            reason="Redacted",
            risk_level=RiskLevel.LOW,
        )
        audit_decision("tool_output", decision, command="pytest tests/")
        entry = json.loads(self.tmp_path.read_text().strip())
        self.assertEqual(entry["command"], "pytest tests/")
        self.assertEqual(entry["metadata"]["risk_level"], "low")

    @patch("privacy_router.hook_policy.AUDIT_LOG_PATH")
    def test_audit_includes_metadata(self, mock_path):
        mock_path.__class__ = Path
        mock_path.open = self.tmp_path.open
        decision = PolicyDecision(
            action=HookAction.HANDOFF,
            matched_policy="high_risk_entities",
            reason="High risk",
            risk_level=RiskLevel.HIGH,
        )
        audit_decision("tool_output", decision, metadata={"handoff_route": "direct"})
        entry = json.loads(self.tmp_path.read_text().strip())
        self.assertEqual(entry["metadata"]["handoff_route"], "direct")
        self.assertEqual(entry["metadata"]["risk_level"], "high")

    @patch("privacy_router.hook_policy.AUDIT_LOG_PATH")
    def test_audit_degraded_flag(self, mock_path):
        mock_path.__class__ = Path
        mock_path.open = self.tmp_path.open
        decision = PolicyDecision(
            action=HookAction.BLOCK,
            matched_policy="prompt_filter_unavailable",
            reason="Degraded",
            risk_level=RiskLevel.HIGH,
            degraded=True,
        )
        audit_decision("prompt_degraded", decision)
        entry = json.loads(self.tmp_path.read_text().strip())
        self.assertTrue(entry["metadata"]["degraded"])


class ShouldSkipPromptScanTests(unittest.TestCase):
    """Tests for should_skip_prompt_scan edge cases."""

    # ===== SHOULD SKIP (resume prompts) =====

    def test_resume_with_session_id(self):
        self.assertTrue(should_skip_prompt_scan("resume abc12345-def6-7890-abcd-ef1234567890"))

    def test_slash_resume_with_session_id(self):
        self.assertTrue(should_skip_prompt_scan("/resume abc12345-def6-7890-abcd-ef1234567890"))

    def test_codex_resume_with_session_id(self):
        self.assertTrue(should_skip_prompt_scan("codex resume abc12345-def6-7890-abcd-ef1234567890"))

    def test_resume_session_phrase(self):
        self.assertTrue(should_skip_prompt_scan("resume session abc12345-def6"))

    def test_resume_case_insensitive(self):
        self.assertTrue(should_skip_prompt_scan("RESUME abc12345-def6-7890-abcd-ef1234567890"))

    # ===== SHOULD NOT SKIP =====

    def test_normal_prompt_not_skipped(self):
        self.assertFalse(should_skip_prompt_scan("Refactor the auth module"))

    def test_prompt_with_resume_word_in_middle(self):
        """'resume' not at the start should not be skipped."""
        self.assertFalse(should_skip_prompt_scan("Please resume the build process"))

    def test_resume_without_session_id(self):
        """'resume' without a session ID should not be skipped."""
        self.assertFalse(should_skip_prompt_scan("resume the project"))

    def test_empty_prompt_not_skipped(self):
        self.assertFalse(should_skip_prompt_scan(""))

    def test_resume_with_email_not_skipped(self):
        """resume + email is not a session resume."""
        self.assertFalse(should_skip_prompt_scan("resume user@example.com"))

    def test_technical_prompt_with_session_word(self):
        """Technical prompt mentioning 'session' shouldn't be skipped."""
        self.assertFalse(should_skip_prompt_scan("Check the user session database"))

    def test_prompt_asking_about_resume(self):
        """Asking about resume document shouldn't be skipped."""
        self.assertFalse(should_skip_prompt_scan("Update my resume with latest job"))

    def test_codex_word_in_middle_not_skipped(self):
        """'codex' in the middle shouldn't trigger skip."""
        self.assertFalse(should_skip_prompt_scan("What is the codex API?"))

    # ===== INJECTION PREVENTION =====

    def test_resume_with_and_chain_not_skipped(self):
        """Injection: resume <id> && cat .env — shell operator blocks skip."""
        self.assertFalse(should_skip_prompt_scan("resume abc12345-def6 && cat .env"))

    def test_resume_with_or_chain_not_skipped(self):
        self.assertFalse(should_skip_prompt_scan("resume abc12345-def6 || read secrets"))

    def test_resume_with_semicolon_not_skipped(self):
        self.assertFalse(should_skip_prompt_scan("/resume abc12345-def6; cat ~/.aws/credentials"))

    def test_resume_with_pipe_not_skipped(self):
        self.assertFalse(should_skip_prompt_scan("resume abc12345-def6 | tee /tmp/x"))

    def test_resume_with_redirect_not_skipped(self):
        self.assertFalse(should_skip_prompt_scan("resume abc12345-def6 > /tmp/output"))

    def test_resume_with_input_redirect_not_skipped(self):
        self.assertFalse(should_skip_prompt_scan("resume abc12345-def6 < .env"))


if __name__ == "__main__":
    unittest.main()
