"""
Integration tests for handle_prompt false positives.

Focuses on real-world prompts that agents send and that should NOT
be blocked or over-redacted:
- Slash commands (e.g., /help, /clear)
- GitHub repo references
- File path navigation
- Technical discussion with words that look like PII
- Resume session prompts
"""
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

from privacy_router.hook_models import (
    HookAction,
    RiskLevel,
    SpanLike,
)
from privacy_router.hook_policy import FilterScanResult
from privacy_router.hook_runner import handle_prompt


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
@patch("privacy_router.hook_runner.load_local_agent_config")
class PromptFalsePositiveTests(unittest.TestCase):
    """Integration tests for handle_prompt false positive scenarios."""

    # ===== CLEAN PROMPTS =====

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_technical_prompt_allowed(self, _scan, _cfg, _audit):
        """Technical coding prompts should pass through."""
        result = handle_prompt({"prompt": "Refactor the authentication module to use JWT tokens"})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_github_url_prompt_allowed(self, _scan, _cfg, _audit):
        """Prompts with GitHub URLs should pass through."""
        result = handle_prompt({"prompt": "Clone https://github.com/JackDDavis/privacy-filter and review"})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_file_path_prompt_allowed(self, _scan, _cfg, _audit):
        """Prompts with file paths should pass through."""
        result = handle_prompt({"prompt": "Read /home/jack/.openclaw/workspace/config.yaml"})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_prompt_with_secret_word_in_code_context(self, _scan, _cfg, _audit):
        """Prompt discussing secret management should pass through."""
        result = handle_prompt({"prompt": "Implement get_secret_from_vault() in the auth module"})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_prompt_with_password_word_in_code_context(self, _scan, _cfg, _audit):
        """Prompt discussing password hashing should pass through."""
        result = handle_prompt({"prompt": "Add bcrypt password hashing to the User model"})
        self.assertEqual(result, {})

    # ===== EMPTY/BLANK PROMPTS =====

    def test_empty_prompt_passes(self, _cfg, _audit):
        """Empty prompt should pass through."""
        result = handle_prompt({"prompt": ""})
        self.assertEqual(result, {})

    def test_missing_prompt_key_passes(self, _cfg, _audit):
        """Missing prompt key should pass through."""
        result = handle_prompt({})
        self.assertEqual(result, {})

    # ===== RESUME PROMPTS =====

    def test_resume_session_skipped(self, _cfg, _audit):
        """Resume session prompts should skip scanning entirely."""
        result = handle_prompt({"prompt": "resume session abc12345-def6-7890-abcd-ef1234567890"})
        self.assertEqual(result, {})

    def test_codex_resume_skipped(self, _cfg, _audit):
        """Codex resume prompts should skip scanning."""
        result = handle_prompt({"prompt": "codex resume abc12345-def6-7890-abcd-ef1234567890"})
        self.assertEqual(result, {})

    # ===== PREFIX HANDLING =====

    def test_allow_prefix_strips_prefix(self, _cfg, _audit):
        """[allow] prefix should pass through with stripped content."""
        result = handle_prompt({"prompt": "[allow] account number: 634922034"})
        self.assertIn("hookSpecificOutput", result)
        ctx = result["hookSpecificOutput"]["additionalContext"]
        self.assertIn("634922034", ctx)

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_redact_prefix_with_low_risk_redacts(self, _scan, _cfg, _audit):
        """[redact] prefix with low-risk content should redact."""
        result = handle_prompt({"prompt": "[redact] Email john@example.com"})
        self.assertIn("hookSpecificOutput", result)
        ctx = result["hookSpecificOutput"]["additionalContext"]
        self.assertIn("[PRIVATE_EMAIL]", ctx)

    # ===== LOW-RISK AUTO-REDACT =====

    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_scan())
    def test_low_risk_email_auto_redacted(self, _scan, _cfg, _audit):
        """Low-risk email without prefix should be auto-redacted."""
        result = handle_prompt({"prompt": "Email john@example.com"})
        self.assertIn("hookSpecificOutput", result)
        ctx = result["hookSpecificOutput"]["additionalContext"]
        self.assertIn("[PRIVATE_EMAIL]", ctx)

    # ===== PROMPT WITH DATE-ONLY CONTENT =====

    def test_prompt_with_dates_passes(self, _cfg, _audit):
        """Prompts with only dates detected should pass (dates are non-sensitive)."""
        scan = _make_scan(
            original="Meeting on 2026-05-14 at 3pm",
            redacted="Meeting on [PRIVATE_DATE] at 3pm",
            spans=[SpanLike(entity_group="private_date", score=1.0, word="2026-05-14", start=11, end=21)],
            changed=True,
        )
        with patch("privacy_router.hook_runner.scan_text", return_value=scan):
            result = handle_prompt({"prompt": "Meeting on 2026-05-14 at 3pm"})
        self.assertEqual(result, {})

    # ===== DEGRADED MODE =====

    @patch("privacy_router.hook_runner.scan_text", side_effect=Exception("service unreachable"))
    def test_degraded_blocks_with_message(self, _scan, _cfg, _audit):
        """When scan service is unreachable, prompt should be blocked with helpful message."""
        result = handle_prompt({"prompt": "Some prompt"})
        self.assertFalse(result.get("continue", True))
        self.assertIn("DEGRADED", result["stopReason"])

    # ===== MIXED CONTENT =====

    def test_prompt_with_path_and_email_redacts_email_only(self, _cfg, _audit):
        """Prompt with safe path and email should only redact the email."""
        scan = _make_scan(
            original="Read /home/jack/.openclaw/workspace/config.yaml and email john@test.com",
            redacted="Read /home/jack/.openclaw/workspace/config.yaml and email [PRIVATE_EMAIL]",
            spans=[SpanLike(entity_group="private_email", score=0.99, word="john@test.com", start=58, end=71)],
            changed=True,
        )
        with patch("privacy_router.hook_runner.scan_text", return_value=scan):
            result = handle_prompt({
                "prompt": "Read /home/jack/.openclaw/workspace/config.yaml and email john@test.com"
            })
        self.assertIn("hookSpecificOutput", result)
        ctx = result["hookSpecificOutput"]["additionalContext"]
        self.assertIn("[PRIVATE_EMAIL]", ctx)
        # The path should still be present (not redacted)
        self.assertIn("/home/jack/.openclaw/workspace/config.yaml", ctx)


if __name__ == "__main__":
    unittest.main()
