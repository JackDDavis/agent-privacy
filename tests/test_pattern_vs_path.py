"""
Tests for rg/grep pattern-vs-path argument parsing.

The key insight: when a user runs `rg TODO secrets/`, the word
"secrets" is a directory path — not the search pattern. Only the
search *pattern* argument should trigger secret search detection.
"""
import unittest

from privacy_router.hook_runner import _structural_risky_match
from privacy_router.hook_policy import _is_secret_search, _extract_rg_pattern


class ExtractRgPatternTests(unittest.TestCase):
    """Tests for _extract_rg_pattern helper."""

    def test_simple_pattern(self):
        self.assertEqual(_extract_rg_pattern("rg secret ."), "secret")

    def test_pattern_with_flags(self):
        self.assertEqual(_extract_rg_pattern("rg -n --hidden secret /path"), "secret")

    def test_pattern_with_type_flag(self):
        """rg -t py pattern — -t consumes 'py' as value."""
        self.assertEqual(_extract_rg_pattern("rg -t py TODO src/"), "TODO")

    def test_pattern_with_glob_flag(self):
        """rg --glob '*.py' pattern — --glob consumes value."""
        self.assertEqual(_extract_rg_pattern("rg --glob '*.py' TODO src/"), "TODO")

    def test_pattern_with_e_flag(self):
        """rg -e pattern — -e consumes 'secret' as its value; first positional is a path."""
        # When -e is used, _extract_rg_pattern returns the first positional (path).
        # But _is_secret_search checks -e patterns separately.
        result = _extract_rg_pattern("rg -e secret src/")
        self.assertEqual(result, "src/")

    def test_e_flag_secret_search_still_detected(self):
        """rg -e secret src/ — IS a secret search (detected via -e flag parsing)."""
        self.assertTrue(_is_secret_search("rg -e secret src/"))

    def test_pattern_after_double_dash(self):
        self.assertEqual(_extract_rg_pattern("rg -- secret src/"), "secret")

    def test_quoted_pattern(self):
        self.assertEqual(_extract_rg_pattern('rg "secret pattern" src/'), "secret pattern")

    def test_no_pattern(self):
        """rg with only flags and no positional args."""
        self.assertIsNone(_extract_rg_pattern("rg -l"))

    def test_not_rg(self):
        self.assertIsNone(_extract_rg_pattern("grep secret src/"))


class RgPathVsPatternTests(unittest.TestCase):
    """Tests for rg where keyword appears in path, not pattern."""

    # ===== TRUE POSITIVES (keyword IS the search pattern) =====

    def test_rg_secret_is_risky(self):
        """Searching for 'secret' — the pattern IS risky."""
        self.assertTrue(_structural_risky_match("rg secret ."))
        self.assertTrue(_is_secret_search("rg secret ."))

    def test_rg_password_with_flags_is_risky(self):
        """Searching for 'password' with flags — still risky."""
        self.assertTrue(_structural_risky_match("rg -n --hidden password /path"))
        self.assertTrue(_is_secret_search("rg -n --hidden password /path"))

    def test_rg_token_is_risky(self):
        """Searching for 'token' — the pattern IS risky."""
        self.assertTrue(_structural_risky_match("rg token src/"))
        self.assertTrue(_is_secret_search("rg token src/"))

    # ===== FALSE POSITIVES (keyword is in PATH, not pattern) =====

    def test_rg_TODO_in_secrets_dir_is_NOT_risky(self):
        """rg TODO secrets/ — 'secrets' is a path, not the pattern."""
        self.assertFalse(_structural_risky_match("rg TODO secrets/"))
        self.assertFalse(_is_secret_search("rg TODO secrets/"))

    def test_rg_TODO_glob_secrets_is_NOT_risky(self):
        """rg --glob 'secrets/*.yaml' TODO — 'secrets' is a glob path."""
        self.assertFalse(_structural_risky_match("rg --glob 'secrets/*.yaml' TODO src/"))
        self.assertFalse(_is_secret_search("rg --glob 'secrets/*.yaml' TODO src/"))

    def test_rg_TODO_path_has_token(self):
        """rg TODO src/tokenizer/ — 'tokenizer' is a path, not pattern."""
        self.assertFalse(_structural_risky_match("rg TODO src/tokenizer/"))
        self.assertFalse(_is_secret_search("rg TODO src/tokenizer/"))

    def test_rg_import_in_secrets_manager(self):
        """rg import secrets_manager.py — 'secrets_manager' is path, not pattern."""
        self.assertFalse(_structural_risky_match("rg import secrets_manager.py"))
        self.assertFalse(_is_secret_search("rg import secrets_manager.py"))

    def test_rg_class_in_password_dir(self):
        """rg class password/ — 'password' is path, not pattern."""
        self.assertFalse(_structural_risky_match("rg class password/"))
        self.assertFalse(_is_secret_search("rg class password/"))

    # ===== EDGE CASES =====

    def test_rg_secret_with_type_flag(self):
        """rg -t py secret — '-t py' is a flag+value, 'secret' is the pattern."""
        self.assertTrue(_structural_risky_match("rg -t py secret src/"))
        self.assertTrue(_is_secret_search("rg -t py secret src/"))

    def test_rg_detect_secrets_still_not_risky(self):
        """rg detect-secrets — compound word still not risky."""
        self.assertFalse(_is_secret_search("rg detect-secrets .pre-commit-config.yaml"))


class GrepPathVsPatternTests(unittest.TestCase):
    """Tests for grep where keyword appears in path, not pattern."""

    # ===== TRUE POSITIVES =====

    def test_grep_secret_is_risky(self):
        """grep secret file.txt — 'secret' IS the pattern."""
        self.assertTrue(_structural_risky_match("grep secret file.txt"))

    def test_grep_password_recursive_is_risky(self):
        """grep -r password /etc/ — 'password' IS the pattern."""
        self.assertTrue(_structural_risky_match("grep -r password /etc/"))

    def test_grep_token_is_risky(self):
        """grep token config.txt — 'token' IS the pattern."""
        self.assertTrue(_structural_risky_match("grep token config.txt"))

    # ===== FALSE POSITIVES =====

    def test_grep_TODO_in_secrets_file_is_NOT_risky(self):
        """grep TODO secrets/config.txt — 'secrets' is a path."""
        self.assertFalse(_structural_risky_match("grep TODO secrets/config.txt"))

    def test_grep_import_in_password_module(self):
        """grep import password_utils.py — 'password_utils' is a path."""
        self.assertFalse(_structural_risky_match("grep import password_utils.py"))

    def test_grep_class_in_token_dir(self):
        """grep class src/token/ — 'token' is a path."""
        self.assertFalse(_structural_risky_match("grep class src/token/"))

    def test_grep_def_in_api_key_file(self):
        """grep def api_key_handler.py — 'api_key_handler' is a path."""
        self.assertFalse(_structural_risky_match("grep def api_key_handler.py"))


class GrepExplicitPatternTests(unittest.TestCase):
    """Tests for grep -e / --regexp explicit pattern handling."""

    def test_grep_e_secret_is_risky(self):
        """grep -e secret tests/ — secret IS the pattern via -e flag."""
        self.assertTrue(_structural_risky_match("grep -e secret tests/"))

    def test_grep_e_api_key_is_risky(self):
        """grep -e api_key tests/ — api_key IS the pattern via -e flag."""
        self.assertTrue(_structural_risky_match("grep -e api_key tests/"))

    def test_grep_e_TODO_in_secrets_dir_is_NOT_risky(self):
        """grep -e TODO secrets/ — TODO is the -e pattern, not secret."""
        self.assertFalse(_structural_risky_match("grep -e TODO secrets/"))

    def test_grep_regexp_password_is_risky(self):
        """grep --regexp password file.txt — password IS the pattern."""
        self.assertTrue(_structural_risky_match("grep --regexp password file.txt"))


class RgExplicitPatternStructuralTests(unittest.TestCase):
    """Tests for rg -e in _structural_risky_match (not just _is_secret_search)."""

    def test_rg_e_secret_is_risky_structural(self):
        """rg -e secret src/ — secret IS the pattern via -e flag."""
        self.assertTrue(_structural_risky_match("rg -e secret src/"))

    def test_rg_e_TODO_in_secrets_dir_is_NOT_risky_structural(self):
        """rg -e TODO secrets/ — TODO is the -e pattern."""
        self.assertFalse(_structural_risky_match("rg -e TODO secrets/"))


if __name__ == "__main__":
    unittest.main()
