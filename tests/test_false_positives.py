"""
Edge case tests for Privacy Router to catch and prevent false positives.

Focuses on common scenarios that trigger false blocks:
- Workspace paths (safe to process)
- URLs with various formats
- Package manager output (pip, npm, cargo)
- JSON/structured data field names
- Code comments and variable names
- Shell syntax and command expansion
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

_HOME = str(Path.home())


class FalsePositiveTests(unittest.TestCase):
    """Tests for edge cases that commonly cause false positives."""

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

    # ===== PATH REDACTION FALSE POSITIVES =====

    def test_workspace_path_with_email_domain_like_pattern_is_allowed(self):
        """Test that workspace paths with 'example.com' in the path don't get flagged."""
        decision = classify_bash_policy(
            command=f"cat {_HOME}/.openclaw/workspace/example.com/config.json",
            content=f"path={_HOME}/.openclaw/workspace/example.com/config.json",
            scan=self.make_scan(
                original=f"path={_HOME}/.openclaw/workspace/example.com/config.json",
                redacted=f"path={_HOME}/.openclaw/workspace/example.com/config.json",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)
        self.assertEqual(decision.risk_level, RiskLevel.NONE)

    def test_url_in_bash_output_does_not_get_flagged_as_email(self):
        """Test that URLs like https://api.example.com/path don't trigger email redaction."""
        decision = classify_bash_policy(
            command="curl https://api.example.com",
            content="Response from https://api.example.com/v1/status: OK",
            scan=self.make_scan(
                original="Response from https://api.example.com/v1/status: OK",
                redacted="Response from https://api.example.com/v1/status: OK",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_localhost_url_with_port_is_allowed(self):
        """Test that localhost URLs with ports are not flagged."""
        decision = classify_bash_policy(
            command="curl localhost:8000",
            content="Server running at http://localhost:8000/api",
            scan=self.make_scan(
                original="Server running at http://localhost:8000/api",
                redacted="Server running at http://localhost:8000/api",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== PACKAGE OUTPUT FALSE POSITIVES =====

    def test_npm_output_with_word_secret_is_allowed(self):
        """Test that npm package names containing 'secret' don't trigger handoff."""
        decision = classify_bash_policy(
            command="npm list",
            content="npm notice\nnpm notice New minor version of npm-secrets available",
            scan=self.make_scan(
                original="npm notice\nnpm notice New minor version of npm-secrets available",
                redacted="npm notice\nnpm notice New minor version of npm-secrets available",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_pip_install_output_with_egg_suffix_is_allowed(self):
        """Test that pip output with .egg-info is allowed."""
        decision = classify_bash_policy(
            command="pip install package",
            content="Successfully installed package-1.0.0 (.egg-info)",
            scan=self.make_scan(
                original="Successfully installed package-1.0.0 (.egg-info)",
                redacted="Successfully installed package-1.0.0 (.egg-info)",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_cargo_output_does_not_block(self):
        """Test that cargo build output is allowed."""
        decision = classify_bash_policy(
            command="cargo build",
            content="Compiling project v0.1.0\nFinished release [optimized] target(s)",
            scan=self.make_scan(
                original="Compiling project v0.1.0\nFinished release [optimized] target(s)",
                redacted="Compiling project v0.1.0\nFinished release [optimized] target(s)",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== JSON/STRUCTURED DATA FALSE POSITIVES =====

    def test_json_field_name_account_number_is_allowed_in_code(self):
        """Test that account_number as a JSON field name doesn't trigger handoff."""
        decision = classify_prompt_policy(
            'Define a schema with "account_number": string',
            self.make_scan(
                original='Define a schema with "account_number": string',
                redacted='Define a schema with "account_number": string',
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_json_with_admin_user_field_is_allowed(self):
        """Test that admin user references in JSON don't get flagged."""
        decision = classify_bash_policy(
            command="cat users.json",
            content='{"admin_user": "root", "admin_email": "admin@example.com"}',
            scan=self.make_scan(
                original='{"admin_user": "root", "admin_email": "admin@example.com"}',
                redacted='{"admin_user": "root", "admin_email": "admin@example.com"}',
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_yaml_config_with_secret_field_name_is_allowed(self):
        """Test that secret as a field name (not value) is allowed in config."""
        decision = classify_bash_policy(
            command="cat config.yml",
            content="database:\n  host: localhost\n  secret: (not set)",
            scan=self.make_scan(
                original="database:\n  host: localhost\n  secret: (not set)",
                redacted="database:\n  host: localhost\n  secret: (not set)",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== CODE COMMENT FALSE POSITIVES =====

    def test_code_comment_with_email_variable_is_allowed(self):
        """Test that variable references in comments don't trigger redaction."""
        decision = classify_prompt_policy(
            "# TODO: send notification to user_email variable",
            self.make_scan(
                original="# TODO: send notification to user_email variable",
                redacted="# TODO: send notification to user_email variable",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_code_example_with_generic_email_is_redacted_properly(self):
        """Test that email in code examples gets redacted (not blocked)."""
        decision = classify_prompt_policy(
            "Example: const email = 'user@example.com';",
            self.make_scan(
                original="Example: const email = 'user@example.com';",
                redacted="Example: const email = '[PRIVATE_EMAIL]';",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=0.95,
                        word="user@example.com",
                        start=26,
                        end=42,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.risk_level, RiskLevel.LOW)

    # ===== SHELL SYNTAX FALSE POSITIVES =====

    def test_shell_variable_expansion_is_allowed(self):
        """Test that shell variable expansion syntax doesn't cause false positives."""
        decision = classify_bash_policy(
            command="echo $EMAIL",
            content="Value: $EMAIL",
            scan=self.make_scan(
                original="Value: $EMAIL",
                redacted="Value: $EMAIL",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_command_substitution_output_is_allowed(self):
        """Test that command substitution syntax doesn't get flagged."""
        decision = classify_bash_policy(
            command="echo $(hostname)",
            content="Current host: $(hostname)",
            scan=self.make_scan(
                original="Current host: $(hostname)",
                redacted="Current host: $(hostname)",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_pipe_and_redirection_in_command_output_is_allowed(self):
        """Test that shell redirect operators in output don't trigger false positives."""
        decision = classify_bash_policy(
            command="cat script.sh",
            content="echo 'data' | grep pattern > output.txt",
            scan=self.make_scan(
                original="echo 'data' | grep pattern > output.txt",
                redacted="echo 'data' | grep pattern > output.txt",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== DATE/TIME FALSE POSITIVES =====

    def test_multiple_dates_in_output_are_allowed(self):
        """Test that multiple dates in output don't cause false positives."""
        decision = classify_bash_policy(
            command="git log",
            content="2026-05-10 Fix bug\n2026-05-09 Refactor\n2026-05-08 Add feature",
            scan=self.make_scan(
                original="2026-05-10 Fix bug\n2026-05-09 Refactor\n2026-05-08 Add feature",
                redacted="2026-05-10 Fix bug\n2026-05-09 Refactor\n2026-05-08 Add feature",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_timestamp_with_timezone_is_allowed(self):
        """Test that timestamps with timezone info are allowed."""
        decision = classify_bash_policy(
            command="date",
            content="2026-05-14T12:30:45Z",
            scan=self.make_scan(
                original="2026-05-14T12:30:45Z",
                redacted="2026-05-14T12:30:45Z",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== BOUNDED READ CONTEXT =====

    def test_bounded_read_grep_with_email_result_is_redacted_not_blocked(self):
        """Test that grep output with email is redacted (LOW risk), not blocked."""
        decision = classify_bash_policy(
            command="grep -r email .",
            content="config.py:  email = 'user@example.com'",
            scan=self.make_scan(
                original="config.py:  email = 'user@example.com'",
                redacted="config.py:  email = '[PRIVATE_EMAIL]'",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=0.99,
                        word="user@example.com",
                        start=20,
                        end=36,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.risk_level, RiskLevel.LOW)

    def test_ls_output_with_file_containing_email_pattern_is_allowed(self):
        """Test that ls output with email-like filenames is allowed."""
        decision = classify_bash_policy(
            command="ls -la",
            content="backup_user@example.com.tar.gz",
            scan=self.make_scan(
                original="backup_user@example.com.tar.gz",
                redacted="backup_user@example.com.tar.gz",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== MIXED CONTENT =====

    def test_documentation_with_mixed_safe_and_risky_content(self):
        """Test mixed content: safe paths, URLs, but actual email."""
        decision = classify_prompt_policy(
            f"See {_HOME}/.openclaw/workspace/README.md or email john.doe@secret-corp.com",
            self.make_scan(
                original=f"See {_HOME}/.openclaw/workspace/README.md or email john.doe@secret-corp.com",
                redacted=f"See {_HOME}/.openclaw/workspace/README.md or email [PRIVATE_EMAIL]",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=0.98,
                        word="john.doe@secret-corp.com",
                        start=56,
                        end=81,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.risk_level, RiskLevel.LOW)

    def test_code_with_example_domain_and_real_domain(self):
        """Test that example.com doesn't get flagged but real domain might."""
        decision = classify_prompt_policy(
            "API endpoint: https://api.example.com vs https://api.mycompany.internal",
            self.make_scan(
                original="API endpoint: https://api.example.com vs https://api.mycompany.internal",
                redacted="API endpoint: https://api.example.com vs https://api.mycompany.internal",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== NUMERIC/GENERIC FALSE POSITIVES =====

    def test_hex_value_not_flagged_as_secret(self):
        """Test that hex values aren't flagged as secrets."""
        decision = classify_bash_policy(
            command="echo $VAR",
            content="hash: 0x1a2b3c4d5e6f",
            scan=self.make_scan(
                original="hash: 0x1a2b3c4d5e6f",
                redacted="hash: 0x1a2b3c4d5e6f",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_uuid_not_flagged_as_secret(self):
        """Test that UUIDs aren't flagged as secrets."""
        decision = classify_bash_policy(
            command="cat output.json",
            content='{"id": "550e8400-e29b-41d4-a716-446655440000"}',
            scan=self.make_scan(
                original='{"id": "550e8400-e29b-41d4-a716-446655440000"}',
                redacted='{"id": "550e8400-e29b-41d4-a716-446655440000"}',
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_version_string_not_flagged(self):
        """Test that version strings like v1.2.3 aren't flagged."""
        decision = classify_bash_policy(
            command="npm list",
            content="my-secret-lib@2.1.0",
            scan=self.make_scan(
                original="my-secret-lib@2.1.0",
                redacted="my-secret-lib@2.1.0",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    # ===== VERIFICATION COMMAND CONTEXT =====

    def test_pytest_output_with_email_in_traceback_is_redacted(self):
        """Test that pytest output with email is redacted, not blocked."""
        decision = classify_bash_policy(
            command="pytest tests/ -v",
            content="FAILED test_email_sender - Error: Cannot contact admin@company.com",
            scan=self.make_scan(
                original="FAILED test_email_sender - Error: Cannot contact admin@company.com",
                redacted="FAILED test_email_sender - Error: Cannot contact [PRIVATE_EMAIL]",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=0.97,
                        word="admin@company.com",
                        start=51,
                        end=68,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.risk_level, RiskLevel.LOW)

    def test_mypy_output_with_path_containing_secret_dir(self):
        """Test that mypy output with 'secret' in path is allowed."""
        decision = classify_bash_policy(
            command="mypy src/",
            content="src/secret_manager.py:5: error: Unsupported operand types",
            scan=self.make_scan(
                original="src/secret_manager.py:5: error: Unsupported operand types",
                redacted="src/secret_manager.py:5: error: Unsupported operand types",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)


if __name__ == "__main__":
    unittest.main()
