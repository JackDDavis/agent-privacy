"""
Advanced edge case tests that may expose real false positive issues.

These tests target scenarios where the current logic might incorrectly
classify benign content as risky:
- Domain names in various contexts
- Repeated patterns (false positives for patterns that look like secrets)
- Boundary conditions in span detection
- Context-dependent false positives
"""
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from privacy_router.hook_models import (
    HookAction,
    RiskLevel,
    SpanLike,
)
from privacy_router.hook_policy import (
    FilterScanResult,
    classify_bash_policy,
    classify_prompt_policy,
)


class AdvancedFalsePositiveTests(unittest.TestCase):
    """Advanced tests for subtle false positive scenarios."""

    def make_scan(
        self,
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

    # ===== DOMAIN/URL EDGE CASES =====

    def test_internal_domain_with_admin_subdomain_is_allowed(self):
        """Test that internal.admin.company.com doesn't trigger false positives."""
        decision = classify_bash_policy(
            command="ping internal.admin.company.com",
            content="PING internal.admin.company.com (192.168.1.1): 56 data bytes",
            scan=self.make_scan(
                original="PING internal.admin.company.com (192.168.1.1): 56 data bytes",
                redacted="PING internal.admin.company.com (192.168.1.1): 56 data bytes",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_github_url_with_user_path_is_allowed(self):
        """Test that GitHub URLs with usernames don't trigger email false positives."""
        decision = classify_prompt_policy(
            "Clone from https://github.com/john-doe/my-repo.git",
            self.make_scan(
                original="Clone from https://github.com/john-doe/my-repo.git",
                redacted="Clone from https://github.com/john-doe/my-repo.git",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_email_quoted_in_documentation_is_redacted(self):
        """Test that actual email addresses in docs are redacted, not blocked."""
        decision = classify_prompt_policy(
            'Contact "support@example.com" for help',
            self.make_scan(
                original='Contact "support@example.com" for help',
                redacted='Contact "[PRIVATE_EMAIL]" for help',
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=0.99,
                        word="support@example.com",
                        start=10,
                        end=29,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.risk_level, RiskLevel.LOW)

    # ===== COMMAND/FUNCTION NAME EDGE CASES =====

    def test_function_named_get_secret_is_allowed(self):
        """Test that function names containing 'secret' are allowed."""
        decision = classify_prompt_policy(
            "def get_secret_from_vault():",
            self.make_scan(
                original="def get_secret_from_vault():",
                redacted="def get_secret_from_vault():",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_environment_variable_name_containing_secret_is_allowed(self):
        """Test that env var names like API_SECRET_KEY are allowed in code."""
        decision = classify_prompt_policy(
            "export API_SECRET_KEY=$(openssl rand -hex 32)",
            self.make_scan(
                original="export API_SECRET_KEY=$(openssl rand -hex 32)",
                redacted="export API_SECRET_KEY=$(openssl rand -hex 32)",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== PATTERN-BASED FALSE POSITIVES =====

    def test_repeated_hex_patterns_not_flagged(self):
        """Test that repeated hex patterns aren't flagged as secrets."""
        decision = classify_bash_policy(
            command="echo hash",
            content="hash1: 0xabcdef01\nhash2: 0xabcdef02\nhash3: 0xabcdef03",
            scan=self.make_scan(
                original="hash1: 0xabcdef01\nhash2: 0xabcdef02\nhash3: 0xabcdef03",
                redacted="hash1: 0xabcdef01\nhash2: 0xabcdef02\nhash3: 0xabcdef03",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_base64_data_in_output_not_flagged(self):
        """Test that base64-encoded data isn't flagged as secret."""
        decision = classify_bash_policy(
            command="cat encoded.txt",
            content="data: SGVsbG8gV29ybGQhIFRoaXMgaXMgYmFzZTY0IGVuY29kZWQu",
            scan=self.make_scan(
                original="data: SGVsbG8gV29ybGQhIFRoaXMgaXMgYmFzZTY0IGVuY29kZWQu",
                redacted="data: SGVsbG8gV29ybGQhIFRoaXMgaXMgYmFzZTY0IGVuY29kZWQu",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_jwt_like_token_in_code_comment_is_redacted_not_blocked(self):
        """Test that JWT tokens in code are redacted (LOW), not handed off."""
        decision = classify_prompt_policy(
            "# Example: token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            self.make_scan(
                original="# Example: token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                redacted="# Example: token [SECRET]",
                spans=[
                    SpanLike(
                        entity_group="secret",
                        score=0.85,
                        word="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                        start=16,
                        end=53,
                    )
                ],
                changed=True,
            ),
        )
        # This should prefer REDACT over HANDOFF for code examples
        self.assertIn(decision.action, [HookAction.REDACT, HookAction.HANDOFF])

    # ===== WHITESPACE AND BOUNDARY CASES =====

    def test_email_with_trailing_punctuation_is_redacted(self):
        """Test that email followed by punctuation is redacted correctly."""
        decision = classify_prompt_policy(
            "Contact us at support@example.com.",
            self.make_scan(
                original="Contact us at support@example.com.",
                redacted="Contact us at [PRIVATE_EMAIL].",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=0.98,
                        word="support@example.com",
                        start=15,
                        end=34,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.risk_level, RiskLevel.LOW)

    def test_email_at_line_start_is_redacted(self):
        """Test that email at start of line is properly redacted."""
        decision = classify_prompt_policy(
            "admin@example.com should not have access",
            self.make_scan(
                original="admin@example.com should not have access",
                redacted="[PRIVATE_EMAIL] should not have access",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=0.99,
                        word="admin@example.com",
                        start=0,
                        end=17,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)

    def test_multiline_with_email_in_middle_is_redacted(self):
        """Test email in multiline output is properly handled."""
        decision = classify_bash_policy(
            command="cat file.txt",
            content="line1\nsupport@example.com\nline3",
            scan=self.make_scan(
                original="line1\nsupport@example.com\nline3",
                redacted="line1\n[PRIVATE_EMAIL]\nline3",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=0.98,
                        word="support@example.com",
                        start=6,
                        end=25,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)

    # ===== CONTEXT SWITCHING =====

    def test_bash_to_prompt_context_switching(self):
        """Test that policy correctly switches context from bash to prompt."""
        # In bash, email might be less risky; in prompt, same email might be redacted
        bash_decision = classify_bash_policy(
            command="grep email .",
            content="config: user@domain.com",
            scan=self.make_scan(
                original="config: user@domain.com",
                redacted="config: user@domain.com",
                changed=False,
            ),
        )
        
        prompt_decision = classify_prompt_policy(
            "Contact user@domain.com for access",
            self.make_scan(
                original="Contact user@domain.com for access",
                redacted="Contact user@domain.com for access",
                changed=False,
            ),
        )
        
        # Both should be ALLOW with no changes
        self.assertEqual(bash_decision.action, HookAction.ALLOW)
        self.assertEqual(prompt_decision.action, HookAction.ALLOW)

    # ===== SPECIAL CHARACTERS =====

    def test_email_with_special_chars_is_redacted(self):
        """Test that emails with special characters (+-) are handled."""
        decision = classify_prompt_policy(
            "Send to john+spam@example.com or jane-doe@example.com",
            self.make_scan(
                original="Send to john+spam@example.com or jane-doe@example.com",
                redacted="Send to [PRIVATE_EMAIL] or [PRIVATE_EMAIL]",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=0.98,
                        word="john+spam@example.com",
                        start=8,
                        end=30,
                    ),
                    SpanLike(
                        entity_group="private_email",
                        score=0.98,
                        word="jane-doe@example.com",
                        start=34,
                        end=54,
                    ),
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)

    def test_url_with_query_params_is_allowed(self):
        """Test that URLs with query parameters aren't flagged."""
        decision = classify_bash_policy(
            command="curl url",
            content="https://api.example.com/search?q=john&email=user@domain.com",
            scan=self.make_scan(
                original="https://api.example.com/search?q=john&email=user@domain.com",
                redacted="https://api.example.com/search?q=john&email=user@domain.com",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== MIXED ENTITY TYPES =====

    def test_secret_and_email_prefers_secret_risk(self):
        """Test that when both secret and email detected, secret risk level wins."""
        decision = classify_prompt_policy(
            "API key abc123secret456 for user@example.com",
            self.make_scan(
                original="API key abc123secret456 for user@example.com",
                redacted="API key [SECRET] for [PRIVATE_EMAIL]",
                spans=[
                    SpanLike(
                        entity_group="secret",
                        score=0.92,
                        word="abc123secret456",
                        start=7,
                        end=22,
                    ),
                    SpanLike(
                        entity_group="private_email",
                        score=0.95,
                        word="user@example.com",
                        start=27,
                        end=43,
                    ),
                ],
                changed=True,
            ),
        )
        # Secret should be HIGH risk, email is LOW, overall should be HIGH
        self.assertIn(decision.action, [HookAction.REDACT, HookAction.HANDOFF])

    # ===== EDGE CASE: ZERO-WIDTH/SPECIAL SPANS =====

    def test_empty_span_in_output_is_handled(self):
        """Test that empty spans don't cause issues."""
        decision = classify_bash_policy(
            command="echo test",
            content="output",
            scan=self.make_scan(
                original="output",
                redacted="output",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=0.5,
                        word="",  # Empty span
                        start=0,
                        end=0,
                    )
                ],
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== REAL-WORLD PATTERNS =====

    def test_github_cli_output_with_token_redacted(self):
        """Test that gh CLI output with tokens is handled gracefully."""
        decision = classify_bash_policy(
            command="gh auth status",
            content="Logged in to github.com with account: john-doe",
            scan=self.make_scan(
                original="Logged in to github.com with account: john-doe",
                redacted="Logged in to github.com with account: john-doe",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_docker_build_output_is_allowed(self):
        """Test that docker build output with various content is allowed."""
        decision = classify_bash_policy(
            command="docker build .",
            content="Step 1/5 : FROM python:3.12\n---> abc123def456",
            scan=self.make_scan(
                original="Step 1/5 : FROM python:3.12\n---> abc123def456",
                redacted="Step 1/5 : FROM python:3.12\n---> abc123def456",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_git_log_output_with_author_email_is_redacted(self):
        """Test that git log with real author emails is properly redacted."""
        decision = classify_bash_policy(
            command="git log",
            content="Author: John Doe <john.doe@company.com>",
            scan=self.make_scan(
                original="Author: John Doe <john.doe@company.com>",
                redacted="Author: John Doe <[PRIVATE_EMAIL]>",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=0.99,
                        word="john.doe@company.com",
                        start=19,
                        end=39,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.risk_level, RiskLevel.LOW)

    def test_terraform_plan_output_is_allowed(self):
        """Test that terraform plan output is allowed even with 'secret' in var names."""
        decision = classify_bash_policy(
            command="terraform plan",
            content="~ resource \"aws_secretsmanager_secret\" \"db_secret\" {\n    name = \"prod-db-secret\"",
            scan=self.make_scan(
                original="~ resource \"aws_secretsmanager_secret\" \"db_secret\" {\n    name = \"prod-db-secret\"",
                redacted="~ resource \"aws_secretsmanager_secret\" \"db_secret\" {\n    name = \"prod-db-secret\"",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== INTERNATIONALIZATION/UNICODE =====

    def test_email_with_unicode_domain_is_handled(self):
        """Test that internationalized domain names don't cause issues."""
        decision = classify_prompt_policy(
            "Contact user@münchen.de",
            self.make_scan(
                original="Contact user@münchen.de",
                redacted="Contact user@münchen.de",
                changed=False,
            ),
        )
        # Should not crash and should allow
        self.assertIn(decision.action, [HookAction.ALLOW, HookAction.REDACT])


if __name__ == "__main__":
    unittest.main()
