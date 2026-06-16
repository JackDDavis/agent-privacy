"""
End-to-end integration tests for handle_pre_bash pipeline.

Tests the full flow through the pre-bash guard:
1. Verification command exemption
2. OpenClaw control exemption
3. Secret search interception
4. Structural risky match interception
5. CRUD gate (write/execute skip scan)
6. NLP scan for read/unknown commands
7. Bounded read with changed scan intercept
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
from privacy_router.hook_runner import handle_pre_bash


def _make_scan(*, original="sample", redacted="sample", spans=None, changed=False):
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


def _pii_scan():
    return _make_scan(
        original="cat user@example.com",
        redacted="cat [PRIVATE_EMAIL]",
        spans=[SpanLike(entity_group="private_email", score=0.99, word="user@example.com", start=4, end=20)],
        changed=True,
    )


@patch("privacy_router.hook_runner.audit_decision")
@patch("privacy_router.hook_runner.load_local_agent_config")
class PreBashPipelineIntegrationTests(unittest.TestCase):
    """End-to-end tests for the handle_pre_bash pipeline."""

    # ===== STEP 1: EXEMPTIONS =====

    def test_pytest_exempted(self, _cfg, _audit):
        """pytest is a verification command — exempt from scanning."""
        result = handle_pre_bash({"tool_input": {"command": "pytest tests/ -v"}})
        self.assertEqual(result, {})

    def test_ruff_exempted(self, _cfg, _audit):
        """ruff is a verification command — exempt."""
        result = handle_pre_bash({"tool_input": {"command": "ruff check src/"}})
        self.assertEqual(result, {})

    def test_openclaw_agent_exempted(self, _cfg, _audit):
        """openclaw agent is exempt."""
        result = handle_pre_bash({"tool_input": {"command": "openclaw agent --agent main"}})
        self.assertEqual(result, {})

    # ===== STEP 2: CHEAP INTERCEPTS =====

    def test_rg_secret_intercepted(self, _cfg, _audit):
        """rg secret — intercepted before scan."""
        result = handle_pre_bash({"tool_input": {"command": "rg secret /path"}})
        self.assertEqual(result["decision"], "block")
        self.assertIn("PII GUARD", result["reason"])

    def test_cat_env_intercepted(self, _cfg, _audit):
        """cat .env — intercepted by structural match."""
        result = handle_pre_bash({"tool_input": {"command": "cat .env"}})
        self.assertEqual(result["decision"], "block")
        self.assertIn("PII GUARD", result["reason"])

    def test_cat_ssh_key_intercepted(self, _cfg, _audit):
        """cat ~/.ssh/id_rsa — intercepted by structural match."""
        result = handle_pre_bash({"tool_input": {"command": "cat ~/.ssh/id_rsa"}})
        self.assertEqual(result["decision"], "block")

    # ===== STEP 2: CHEAP INTERCEPTS — FALSE POSITIVES FIXED =====

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_rg_TODO_in_secrets_dir_NOT_intercepted(self, _scan, _cfg, _audit):
        """rg TODO secrets/ — NOT intercepted (secrets is path, not pattern)."""
        result = handle_pre_bash({"tool_input": {"command": "rg TODO secrets/"}})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_cat_env_example_NOT_intercepted(self, _scan, _cfg, _audit):
        """cat .env.example — NOT intercepted (template file)."""
        result = handle_pre_bash({"tool_input": {"command": "cat .env.example"}})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_cat_ssh_pub_key_NOT_intercepted(self, _scan, _cfg, _audit):
        """cat id_rsa.pub — NOT intercepted (public key)."""
        result = handle_pre_bash({"tool_input": {"command": "cat ~/.ssh/id_rsa.pub"}})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_grep_TODO_in_secrets_dir_NOT_intercepted(self, _scan, _cfg, _audit):
        """grep TODO secrets/config.txt — NOT intercepted."""
        result = handle_pre_bash({"tool_input": {"command": "grep TODO secrets/config.txt"}})
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_curl_api_token_refresh_NOT_intercepted(self, _scan, _cfg, _audit):
        """curl /api/token/refresh — NOT intercepted (API endpoint)."""
        result = handle_pre_bash({"tool_input": {"command": "curl http://localhost/api/token/refresh"}})
        self.assertEqual(result, {})

    # ===== STEP 3: CRUD GATE =====

    def test_git_add_skips_scan(self, _cfg, _audit):
        """git add is write — skips scan entirely."""
        with patch("privacy_router.hook_runner.scan_text") as mock_scan:
            result = handle_pre_bash({"tool_input": {"command": "git add ."}})
        self.assertEqual(result, {})
        mock_scan.assert_not_called()

    def test_python_script_skips_scan(self, _cfg, _audit):
        """python script.py is execute — skips scan entirely."""
        with patch("privacy_router.hook_runner.scan_text") as mock_scan:
            result = handle_pre_bash({"tool_input": {"command": "python script.py"}})
        self.assertEqual(result, {})
        mock_scan.assert_not_called()

    def test_npm_install_skips_scan(self, _cfg, _audit):
        """npm install is write — skips scan."""
        with patch("privacy_router.hook_runner.scan_text") as mock_scan:
            result = handle_pre_bash({"tool_input": {"command": "npm install express"}})
        self.assertEqual(result, {})
        mock_scan.assert_not_called()

    # ===== STEP 4: NLP SCAN =====

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_cat_clean_file_passes(self, _scan, _cfg, _audit):
        """cat clean file — scan finds nothing, passes."""
        result = handle_pre_bash({"tool_input": {"command": "cat clean_readme.txt"}})
        self.assertEqual(result, {})
        _scan.assert_called_once()

    @patch("privacy_router.hook_runner.route_handoff", return_value="Handled.")
    @patch("privacy_router.hook_runner.scan_text", return_value=_pii_scan())
    def test_cat_pii_in_command_intercepted(self, _scan, _route, _cfg, _audit):
        """cat command with PII in the command text — intercepted."""
        result = handle_pre_bash({"tool_input": {"command": "cat user@example.com"}})
        self.assertEqual(result["decision"], "block")

    # ===== STEP 5: DEGRADED MODE =====

    @patch("privacy_router.hook_runner.scan_text", side_effect=Exception("service down"))
    def test_scan_failure_passes(self, _scan, _cfg, _audit):
        """When scan fails and no structural match, command passes (fail-open)."""
        result = handle_pre_bash({"tool_input": {"command": "cat readme.txt"}})
        self.assertEqual(result, {})

    # ===== SAFE PATH RANGE EXEMPTION =====

    @patch("privacy_router.hook_runner.scan_text")
    def test_bounded_read_with_only_safe_path_spans_passes(self, mock_scan, _cfg, _audit):
        """ls with a file path that NER flags as private_url must pass when
        the spans overlap with safe_path_ranges."""
        cmd = "ls -la /home/jack/privacy-filter/agent-tools/"
        mock_scan.return_value = FilterScanResult(
            original=cmd,
            redacted="ls -la /home/jack/privacy-filter/agent-tools[PRIVATE_URL]",
            spans=[
                {"entity_group": "private_url", "score": 0.9, "word": "la /home/jack/privacy-filter/agent-tools", "start": 4, "end": 44},
                {"entity_group": "private_url", "score": 0.92, "word": "/", "start": 44, "end": 45},
            ],
            changed=True,
            safe_path_ranges=[{"start": 7, "end": 44}],
            url_replacements=[],
        )
        result = handle_pre_bash({"tool_input": {"command": cmd}})
        self.assertEqual(result, {}, f"Command should pass — path spans overlap safe_path_ranges, got {result}")

    @patch("privacy_router.hook_runner.scan_text")
    def test_bounded_read_with_real_pii_still_intercepted(self, mock_scan, _cfg, _audit):
        """cat with real PII in the command must still be intercepted even with safe paths."""
        cmd = "cat user@example.com /home/jack/privacy-filter/README.md"
        mock_scan.return_value = FilterScanResult(
            original=cmd,
            redacted="cat [PRIVATE_EMAIL] /home/jack/privacy-filter/README.md",
            spans=[
                {"entity_group": "private_email", "score": 0.95, "word": "user@example.com", "start": 4, "end": 20},
                {"entity_group": "private_url", "score": 0.9, "word": "/home/jack/privacy-filter/README.md", "start": 21, "end": 55},
            ],
            changed=True,
            safe_path_ranges=[{"start": 21, "end": 55}],
            url_replacements=[],
        )
        result = handle_pre_bash({"tool_input": {"command": cmd}})
        self.assertEqual(result["decision"], "block")

    # ===== EDGE CASES =====

    def test_empty_tool_input(self, _cfg, _audit):
        result = handle_pre_bash({"tool_input": {}})
        self.assertEqual(result, {})

    def test_string_tool_input(self, _cfg, _audit):
        """String tool_input is used as command."""
        with patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan()):
            result = handle_pre_bash({"tool_input": "cat clean.txt"})
        self.assertEqual(result, {})

    def test_none_tool_input(self, _cfg, _audit):
        result = handle_pre_bash({})
        self.assertEqual(result, {})


if __name__ == "__main__":
    unittest.main()
