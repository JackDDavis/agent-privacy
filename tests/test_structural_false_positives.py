"""
Tests for structural risky match and metadata command false positives.

These tests focus on patterns that commonly trigger false interceptions
in the pre-bash pipeline — things like:
- Code variable names containing 'secret', 'token', 'password'
- AWS/cloud service names with 'secret' in them
- File paths with .env.example, .env.local patterns
- curl commands to API endpoints with 'token' in the URL path
- Metadata commands that shouldn't be scanned at all
"""
import unittest

from privacy_router.hook_runner import (
    _structural_risky_match,
    _is_metadata_command,
)


class StructuralRiskyMatchFalsePositiveTests(unittest.TestCase):
    """Tests for _structural_risky_match false positives."""

    # ===== TRUE POSITIVES (should still match) =====

    def test_rg_secret_in_files_is_risky(self):
        """Searching for 'secret' values is genuinely risky."""
        self.assertTrue(_structural_risky_match("rg secret /path"))

    def test_grep_password_in_etc_is_risky(self):
        """Searching /etc for passwords is genuinely risky."""
        self.assertTrue(_structural_risky_match("grep -r password /etc/"))

    def test_cat_dot_env_is_risky(self):
        """Reading .env files is genuinely risky."""
        self.assertTrue(_structural_risky_match("cat .env"))

    def test_cat_ssh_key_is_risky(self):
        """Reading SSH keys is genuinely risky."""
        self.assertTrue(_structural_risky_match("cat ~/.ssh/id_rsa"))

    def test_curl_with_token_param_is_risky(self):
        """curl with token in query string is risky."""
        self.assertTrue(_structural_risky_match("curl http://example.com?token=abc123"))

    # ===== FALSE POSITIVES TO FIX =====

    def test_rg_secretsmanager_is_NOT_risky(self):
        """Searching for AWS SecretsManager references in code is NOT secret-hunting."""
        self.assertFalse(_structural_risky_match("rg secretsmanager src/"))

    def test_rg_secret_manager_py_is_NOT_risky(self):
        """Searching for a file named secret_manager.py is NOT secret-hunting."""
        self.assertFalse(_structural_risky_match("rg secret_manager.py src/"))

    def test_grep_token_count_is_NOT_risky(self):
        """Searching for 'token_count' variable is NOT secret-hunting."""
        self.assertFalse(_structural_risky_match("grep token_count src/utils.py"))

    def test_grep_tokenize_is_NOT_risky(self):
        """Searching for 'tokenize' function is NOT secret-hunting."""
        self.assertFalse(_structural_risky_match("grep tokenize src/parser.py"))

    def test_grep_password_validator_is_NOT_risky(self):
        """Searching for 'password_validator' module is NOT secret-hunting."""
        self.assertFalse(_structural_risky_match("grep password_validator requirements.txt"))

    def test_cat_env_example_is_NOT_risky(self):
        """Reading .env.example is a template, not actual secrets."""
        self.assertFalse(_structural_risky_match("cat .env.example"))

    def test_cat_env_local_example_is_NOT_risky(self):
        """Reading .env.local.example is a template, not actual secrets."""
        self.assertFalse(_structural_risky_match("cat .env.local.example"))

    def test_curl_api_token_endpoint_is_NOT_risky(self):
        """curl to /api/token/refresh endpoint is API call, not secret extraction."""
        self.assertFalse(_structural_risky_match("curl http://localhost:8000/api/token/refresh"))

    def test_curl_api_key_validation_is_NOT_risky(self):
        """curl to /api_key/validate endpoint is validation, not extraction."""
        self.assertFalse(_structural_risky_match("curl http://localhost:8000/api_key/validate"))

    def test_rg_detect_secrets_config_is_NOT_risky(self):
        """Searching for detect-secrets config is NOT secret-hunting."""
        self.assertFalse(_structural_risky_match("rg detect-secrets .pre-commit-config.yaml"))

    def test_grep_password_hash_function_is_NOT_risky(self):
        """Searching for password_hash function is NOT secret-hunting."""
        self.assertFalse(_structural_risky_match("grep password_hash src/auth.py"))

    # ===== EDGE CASES =====

    def test_cat_with_env_in_path_segment_is_NOT_risky(self):
        """cat with .env in a directory path (not file) should not match."""
        self.assertFalse(_structural_risky_match("cat /path/to/environment/config.json"))

    def test_rg_with_secret_in_quoted_string_is_risky(self):
        """rg searching for literal 'secret' string is still risky."""
        self.assertTrue(_structural_risky_match('rg "secret" /path'))

    def test_empty_command_is_not_risky(self):
        """Empty command should not be risky."""
        self.assertFalse(_structural_risky_match(""))

    def test_cat_readme_is_not_risky(self):
        """Reading README.md is not risky."""
        self.assertFalse(_structural_risky_match("cat README.md"))


class MetadataCommandFalsePositiveTests(unittest.TestCase):
    """Tests for _is_metadata_command edge cases."""

    # ===== TRUE POSITIVES =====

    def test_ls_is_metadata(self):
        self.assertTrue(_is_metadata_command("ls -la"))

    def test_git_log_is_metadata(self):
        self.assertTrue(_is_metadata_command("git log --oneline"))

    def test_git_status_is_metadata(self):
        self.assertTrue(_is_metadata_command("git status"))

    def test_docker_ps_is_metadata(self):
        self.assertTrue(_is_metadata_command("docker ps"))

    def test_pip_list_is_metadata(self):
        self.assertTrue(_is_metadata_command("pip list"))

    # ===== SHOULD NOT BE METADATA =====

    def test_cat_is_not_metadata(self):
        """cat reads file content — should be scanned."""
        self.assertFalse(_is_metadata_command("cat file.txt"))

    def test_grep_is_not_metadata(self):
        """grep searches content — should be scanned."""
        self.assertFalse(_is_metadata_command("grep pattern file.txt"))

    def test_rg_is_not_metadata(self):
        """rg searches content — should be scanned."""
        self.assertFalse(_is_metadata_command("rg pattern"))

    def test_curl_is_not_metadata(self):
        """curl fetches external content — should be scanned."""
        self.assertFalse(_is_metadata_command("curl http://example.com"))

    def test_head_is_not_metadata(self):
        """head reads file content — should be scanned."""
        self.assertFalse(_is_metadata_command("head -n 10 file.txt"))

    def test_tail_is_not_metadata(self):
        """tail reads file content — should be scanned."""
        self.assertFalse(_is_metadata_command("tail -f /var/log/syslog"))

    # ===== WRAPPER SUPPORT =====

    def test_rtk_git_log_is_metadata_when_wrapped(self):
        """rtk wrapper around git log should still be metadata."""
        import os
        old = os.environ.get("PRIVACY_COMMAND_WRAPPERS", "")
        try:
            os.environ["PRIVACY_COMMAND_WRAPPERS"] = "rtk"
            self.assertTrue(_is_metadata_command("rtk git log --oneline"))
        finally:
            if old:
                os.environ["PRIVACY_COMMAND_WRAPPERS"] = old
            else:
                os.environ.pop("PRIVACY_COMMAND_WRAPPERS", None)

    def test_rtk_cat_is_not_metadata_when_wrapped(self):
        """rtk wrapper around cat should still NOT be metadata."""
        import os
        old = os.environ.get("PRIVACY_COMMAND_WRAPPERS", "")
        try:
            os.environ["PRIVACY_COMMAND_WRAPPERS"] = "rtk"
            self.assertFalse(_is_metadata_command("rtk cat file.txt"))
        finally:
            if old:
                os.environ["PRIVACY_COMMAND_WRAPPERS"] = old
            else:
                os.environ.pop("PRIVACY_COMMAND_WRAPPERS", None)

    # ===== EDGE CASES =====

    def test_npm_ls_is_metadata(self):
        """npm ls output is package listing metadata."""
        self.assertTrue(_is_metadata_command("npm ls"))

    def test_git_commit_is_not_metadata(self):
        """git commit is a write, not metadata."""
        self.assertFalse(_is_metadata_command("git commit -m 'fix'"))

    def test_git_clone_is_not_metadata(self):
        """git clone is a write operation."""
        self.assertFalse(_is_metadata_command("git clone https://github.com/foo/bar"))

    def test_python_is_not_metadata(self):
        """python execution is not metadata."""
        self.assertFalse(_is_metadata_command("python script.py"))


if __name__ == "__main__":
    unittest.main()
