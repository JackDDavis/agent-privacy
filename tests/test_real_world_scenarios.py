"""
Real-world scenario tests simulating actual agent workflows.

Each test represents a common pattern that agents encounter
daily — if any of these produce a false positive, it means
the privacy filter is blocking legitimate agent work.
"""
import unittest
from pathlib import Path

_HOME = str(Path.home())
from unittest.mock import patch

from privacy_router.hook_models import HookAction, RiskLevel, SpanLike
from privacy_router.hook_policy import (
    FilterScanResult,
    classify_bash_policy,
    classify_prompt_policy,
    _is_secret_search,
)
from privacy_router.hook_runner import (
    _structural_risky_match,
    _is_metadata_command,
    handle_pre_bash,
    handle_tool_output,
)


def _make_scan(*, original="sample", redacted="sample", spans=None, changed=False):
    return FilterScanResult(
        original=original, redacted=redacted,
        spans=spans or [], changed=changed,
        safe_path_ranges=[], url_replacements=[],
    )

def _clean_scan():
    return _make_scan()


class AgentCodeSearchScenarios(unittest.TestCase):
    """Common code search patterns agents use."""

    def test_rg_for_function_in_secrets_directory(self):
        """Agent searching for a function definition in a 'secrets' module."""
        self.assertFalse(_structural_risky_match("rg 'def validate' secrets/"))
        self.assertFalse(_is_secret_search("rg 'def validate' secrets/"))

    def test_rg_for_import_in_token_module(self):
        """Agent searching for imports in token-related code."""
        self.assertFalse(_structural_risky_match("rg 'from.*import' src/token/"))
        self.assertFalse(_is_secret_search("rg 'from.*import' src/token/"))

    def test_grep_for_todo_in_password_module(self):
        """Agent searching for TODOs in password validation code."""
        self.assertFalse(_structural_risky_match("grep -n TODO src/password_validator.py"))

    def test_rg_for_class_in_api_keys_dir(self):
        """Agent searching for class definitions in api_keys module."""
        self.assertFalse(_structural_risky_match("rg 'class.*:' api_keys/"))
        self.assertFalse(_is_secret_search("rg 'class.*:' api_keys/"))

    def test_grep_for_error_in_secrets_manager(self):
        """Agent searching for error handling in secrets manager."""
        self.assertFalse(_structural_risky_match("grep -n 'except' secrets_manager.py"))

    def test_rg_for_test_in_password_tests(self):
        """Agent searching for test functions in password tests."""
        self.assertFalse(_structural_risky_match("rg 'def test_' tests/test_password.py"))


class AgentFileReadScenarios(unittest.TestCase):
    """Common file read patterns agents use."""

    def test_cat_readme_allowed(self):
        self.assertFalse(_structural_risky_match("cat README.md"))

    def test_cat_pyproject_allowed(self):
        self.assertFalse(_structural_risky_match("cat pyproject.toml"))

    def test_cat_env_example_allowed(self):
        """Template files should be readable."""
        self.assertFalse(_structural_risky_match("cat .env.example"))

    def test_cat_env_sample_allowed(self):
        self.assertFalse(_structural_risky_match("cat .env.sample"))

    def test_cat_gitignore_allowed(self):
        self.assertFalse(_structural_risky_match("cat .gitignore"))

    def test_cat_dockerfile_allowed(self):
        self.assertFalse(_structural_risky_match("cat Dockerfile"))

    def test_cat_ssh_pub_key_allowed(self):
        self.assertFalse(_structural_risky_match("cat ~/.ssh/id_rsa.pub"))

    def test_cat_known_hosts_allowed(self):
        self.assertFalse(_structural_risky_match("cat ~/.ssh/known_hosts"))


class AgentBuildAndTestScenarios(unittest.TestCase):
    """Common build and test patterns."""

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    def test_pytest_with_secret_in_test_name(self, _cfg, _audit):
        """pytest running test files with 'secret' in name should be exempt."""
        result = handle_pre_bash({
            "tool_input": {"command": "pytest tests/test_secret_manager.py -v"}
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    def test_ruff_with_secret_in_path(self, _cfg, _audit):
        """ruff checking files with 'secret' in path should be exempt."""
        result = handle_pre_bash({
            "tool_input": {"command": "ruff check src/secret_manager.py"}
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    def test_mypy_with_password_in_path(self, _cfg, _audit):
        """mypy checking files with 'password' in path should be exempt."""
        result = handle_pre_bash({
            "tool_input": {"command": "mypy src/password_validator.py"}
        })
        self.assertEqual(result, {})


class AgentMetadataScenarios(unittest.TestCase):
    """Metadata commands that should skip scanning."""

    def test_git_log_with_author_format(self):
        self.assertTrue(_is_metadata_command("git log --format='%an %ae' -5"))

    def test_git_diff_stat(self):
        self.assertTrue(_is_metadata_command("git diff --stat"))

    def test_docker_inspect(self):
        self.assertTrue(_is_metadata_command("docker inspect container_name"))

    def test_pip_show_package(self):
        self.assertTrue(_is_metadata_command("pip show requests"))

    def test_npm_ls_depth(self):
        self.assertTrue(_is_metadata_command("npm ls --depth=0"))


class AgentOutputScenarios(unittest.TestCase):
    """Common tool output patterns."""

    @patch("privacy_router.hook_runner.audit_decision")
    def test_git_log_output_skipped(self, _audit):
        """git log output with author names should be skipped."""
        result = handle_tool_output({
            "tool_name": "Bash",
            "tool_input": {"command": "git log --oneline -5"},
            "tool_response": "abc1234 John Doe - Fix auth (2026-05-10)\ndef5678 Jane Smith - Refactor (2026-05-09)",
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.audit_decision")
    def test_ls_output_with_username_skipped(self, _audit):
        """ls output with usernames should be skipped."""
        result = handle_tool_output({
            "tool_name": "Bash",
            "tool_input": {"command": f"ls -la {_HOME}/project"},
            "tool_response": "-rw-r--r-- 1 jack jack 4096 May 10 10:30 main.py\ndrwxr-xr-x 2 jack jack 4096 May 10 10:30 tests",
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    @patch("privacy_router.hook_runner.audit_decision")
    def test_pytest_output_with_clean_content(self, _audit, _scan):
        """Clean pytest output should pass through."""
        result = handle_tool_output({
            "tool_name": "Bash",
            "tool_input": {"command": "pytest tests/ -v"},
            "tool_response": "tests/test_main.py::test_add PASSED\n1 passed in 0.5s",
        })
        self.assertEqual(result, {})


class AgentCurlScenarios(unittest.TestCase):
    """Curl patterns agents use."""

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_curl_health_check(self, _scan, _cfg, _audit):
        """curl to health endpoint should pass."""
        result = handle_pre_bash({
            "tool_input": {"command": "curl http://localhost:8005/health"}
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_curl_api_status(self, _scan, _cfg, _audit):
        """curl to API status endpoint should pass."""
        result = handle_pre_bash({
            "tool_input": {"command": "curl http://localhost:8000/api/status"}
        })
        self.assertEqual(result, {})

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    @patch("privacy_router.hook_runner.scan_text", return_value=_clean_scan())
    def test_curl_with_content_type(self, _scan, _cfg, _audit):
        """curl with Content-Type header should pass."""
        result = handle_pre_bash({
            "tool_input": {"command": 'curl -H "Content-Type: application/json" -d \'{"key":"value"}\' http://localhost:8000/api'}
        })
        self.assertEqual(result, {})


class AgentPromptScenarios(unittest.TestCase):
    """Common prompt patterns agents receive."""

    def test_technical_prompt_about_secrets_module(self):
        """Prompt discussing secrets management code should pass if scan is clean."""
        decision = classify_prompt_policy(
            "Refactor the secrets_manager module to use async vault client",
            _clean_scan(),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_prompt_about_password_hashing(self):
        """Prompt about password hashing should pass."""
        decision = classify_prompt_policy(
            "Add bcrypt password hashing to the User model with salt rounds=12",
            _clean_scan(),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_prompt_about_token_refresh(self):
        """Prompt about JWT token refresh should pass."""
        decision = classify_prompt_policy(
            "Implement token refresh endpoint at /api/token/refresh with sliding window",
            _clean_scan(),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)

    def test_prompt_with_api_key_variable(self):
        """Prompt referencing API_KEY variable should pass if scan is clean."""
        decision = classify_prompt_policy(
            "Read the API_KEY from environment and pass to the client constructor",
            _clean_scan(),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)


if __name__ == "__main__":
    unittest.main()
