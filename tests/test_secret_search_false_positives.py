"""
Tests for _is_secret_search false positives in hook_policy.

The function determines if an rg command is searching for secrets.
It should NOT flag rg searches for:
- AWS SecretsManager references (secretsmanager)
- detect-secrets config files
- token_count / tokenize variables
- password_hash / password_validator modules
"""
import unittest

from privacy_router.hook_policy import _is_secret_search


class SecretSearchFalsePositiveTests(unittest.TestCase):
    """Tests for _is_secret_search to prevent false positives."""

    # ===== TRUE POSITIVES (should be secret search) =====

    def test_rg_secret_is_secret_search(self):
        self.assertTrue(_is_secret_search("rg secret /path"))

    def test_rg_token_is_secret_search(self):
        self.assertTrue(_is_secret_search("rg token /path"))

    def test_rg_password_is_secret_search(self):
        self.assertTrue(_is_secret_search("rg password /path"))

    def test_rg_api_key_is_secret_search(self):
        self.assertTrue(_is_secret_search("rg api_key /path"))

    def test_rg_apikey_is_secret_search(self):
        self.assertTrue(_is_secret_search("rg apikey /path"))

    def test_rg_secrets_plural_is_secret_search(self):
        self.assertTrue(_is_secret_search("rg secrets /path"))

    def test_rg_quoted_secret_is_secret_search(self):
        self.assertTrue(_is_secret_search('rg "secret" /path'))

    # ===== FALSE POSITIVES (should NOT be secret search) =====

    def test_rg_secretsmanager_is_NOT_secret_search(self):
        """AWS SecretsManager code references."""
        self.assertFalse(_is_secret_search("rg secretsmanager src/"))

    def test_rg_detect_secrets_is_NOT_secret_search(self):
        """detect-secrets tool config."""
        self.assertFalse(_is_secret_search("rg detect-secrets .pre-commit-config.yaml"))

    def test_rg_token_count_is_NOT_secret_search(self):
        """Code variable token_count."""
        self.assertFalse(_is_secret_search("rg token_count src/"))

    def test_rg_tokenize_is_NOT_secret_search(self):
        """Code function tokenize."""
        self.assertFalse(_is_secret_search("rg tokenize src/"))

    def test_rg_tokenizer_is_NOT_secret_search(self):
        """Code class tokenizer."""
        self.assertFalse(_is_secret_search("rg tokenizer src/"))

    def test_rg_password_hash_is_NOT_secret_search(self):
        """Code function password_hash."""
        self.assertFalse(_is_secret_search("rg password_hash src/"))

    def test_rg_password_validator_is_NOT_secret_search(self):
        """Code module password_validator."""
        self.assertFalse(_is_secret_search("rg password_validator src/"))

    def test_rg_api_key_validator_is_NOT_secret_search(self):
        """Code function api_key_validator."""
        self.assertFalse(_is_secret_search("rg api_key_validator src/"))

    # ===== NON-RG COMMANDS (should NOT be secret search) =====

    def test_grep_secret_is_NOT_secret_search(self):
        """grep is not rg — _is_secret_search is rg-only."""
        self.assertFalse(_is_secret_search("grep secret /path"))

    def test_cat_secret_is_NOT_secret_search(self):
        self.assertFalse(_is_secret_search("cat secret.txt"))

    def test_empty_is_NOT_secret_search(self):
        self.assertFalse(_is_secret_search(""))


if __name__ == "__main__":
    unittest.main()
