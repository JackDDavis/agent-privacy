"""
Stress and regression tests for regex patterns.

Ensures patterns don't:
- Catastrophically backtrack on long inputs
- Miss matches in unusual positions
- Produce unexpected matches on random data
"""
import time
import unittest

from privacy_router.hook_runner import _structural_risky_match, _is_metadata_command
from privacy_router.hook_policy import _is_secret_search, _extract_rg_pattern


class RegexPerformanceTests(unittest.TestCase):
    """Ensure regex patterns don't catastrophically backtrack."""

    def test_long_rg_command_performance(self):
        """Long rg command with many flags should complete quickly."""
        cmd = "rg " + " ".join([f"--flag{i}" for i in range(100)]) + " pattern src/"
        start = time.monotonic()
        _structural_risky_match(cmd)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.1, f"took {elapsed:.3f}s — possible backtracking")

    def test_long_grep_command_performance(self):
        """Long grep command should complete quickly."""
        cmd = "grep " + " ".join([f"-e pattern{i}" for i in range(50)]) + " file.txt"
        start = time.monotonic()
        _structural_risky_match(cmd)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.1)

    def test_long_cat_path_performance(self):
        """cat with very long path should complete quickly."""
        cmd = "cat " + "/very/long/path/" * 100 + ".env"
        start = time.monotonic()
        _structural_risky_match(cmd)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.1)

    def test_long_curl_url_performance(self):
        """curl with very long URL should complete quickly."""
        cmd = "curl https://api.example.com/" + "/path" * 100 + "/endpoint"
        start = time.monotonic()
        _structural_risky_match(cmd)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.1)

    def test_extract_rg_pattern_many_flags(self):
        """Pattern extraction with many flags should be fast."""
        cmd = "rg " + " ".join([f"--type py --glob '*.py'" for _ in range(20)]) + " pattern src/"
        start = time.monotonic()
        result = _extract_rg_pattern(cmd)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.1)
        self.assertEqual(result, "pattern")


class RegexCorrectnessRegressionTests(unittest.TestCase):
    """Regression tests to ensure all fixes remain correct."""

    # -- .env patterns --
    def test_env_at_end_of_path_is_risky(self):
        self.assertTrue(_structural_risky_match("cat /app/.env"))

    def test_env_with_comment_after_is_risky(self):
        """cat .env # this is a comment — .env still risky."""
        self.assertTrue(_structural_risky_match("cat .env # this is a comment"))

    def test_env_staging_is_risky(self):
        self.assertTrue(_structural_risky_match("cat .env.staging"))

    def test_env_test_is_risky(self):
        self.assertTrue(_structural_risky_match("cat .env.test"))

    # -- SSH key patterns --
    def test_id_rsa_in_deep_path(self):
        self.assertTrue(_structural_risky_match("cat /home/user/.ssh/id_rsa"))

    def test_id_rsa_pub_in_deep_path(self):
        self.assertFalse(_structural_risky_match("cat /home/user/.ssh/id_rsa.pub"))

    # -- rg/grep pattern vs path --
    def test_rg_fix_in_secrets_dir(self):
        """Searching for 'fix' in secrets dir — not risky."""
        self.assertFalse(_structural_risky_match("rg fix secrets/"))
        self.assertFalse(_is_secret_search("rg fix secrets/"))

    def test_rg_secret_alone(self):
        """Just 'rg secret' is risky."""
        self.assertTrue(_structural_risky_match("rg secret"))
        self.assertTrue(_is_secret_search("rg secret"))

    def test_grep_password_standalone(self):
        """grep password — IS risky."""
        self.assertTrue(_structural_risky_match("grep password"))

    # -- curl patterns --
    def test_curl_with_basic_auth_is_risky(self):
        self.assertTrue(_structural_risky_match("curl -u admin:pass123 https://api.example.com"))

    def test_curl_plain_get_is_not_risky(self):
        self.assertFalse(_structural_risky_match("curl https://api.example.com/health"))

    # -- metadata commands --
    def test_ls_is_metadata(self):
        self.assertTrue(_is_metadata_command("ls"))

    def test_git_show_is_metadata(self):
        self.assertTrue(_is_metadata_command("git show HEAD"))

    def test_git_stash_is_metadata(self):
        self.assertTrue(_is_metadata_command("git stash list"))


if __name__ == "__main__":
    unittest.main()
