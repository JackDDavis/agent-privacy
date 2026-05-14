"""
Tests from rubber duck review — addressing blind spots in false positive fixes.

Covers:
1. SSH public key (.pub) false positive
2. .env template exclusion edge cases
3. curl auth header/flag detection
4. id_ecdsa SSH key support
"""
import unittest

from privacy_router.hook_runner import _structural_risky_match


class SSHKeyFalsePositiveTests(unittest.TestCase):
    """SSH key pattern tests — .pub should not be flagged."""

    def test_id_rsa_pub_is_NOT_risky(self):
        """Public keys are not secrets."""
        self.assertFalse(_structural_risky_match("cat ~/.ssh/id_rsa.pub"))

    def test_id_ed25519_pub_is_NOT_risky(self):
        """Public ed25519 key is not a secret."""
        self.assertFalse(_structural_risky_match("cat ~/.ssh/id_ed25519.pub"))

    def test_id_ecdsa_pub_is_NOT_risky(self):
        """Public ecdsa key is not a secret."""
        self.assertFalse(_structural_risky_match("cat ~/.ssh/id_ecdsa.pub"))

    def test_id_rsa_private_IS_risky(self):
        """Private RSA key is a secret."""
        self.assertTrue(_structural_risky_match("cat ~/.ssh/id_rsa"))

    def test_id_ed25519_private_IS_risky(self):
        """Private ed25519 key is a secret."""
        self.assertTrue(_structural_risky_match("cat ~/.ssh/id_ed25519"))

    def test_id_ecdsa_private_IS_risky(self):
        """Private ecdsa key is a secret."""
        self.assertTrue(_structural_risky_match("cat ~/.ssh/id_ecdsa"))

    def test_id_dsa_private_IS_risky(self):
        """Private DSA key is a secret."""
        self.assertTrue(_structural_risky_match("cat ~/.ssh/id_dsa"))

    def test_id_dsa_pub_is_NOT_risky(self):
        """Public DSA key is not a secret."""
        self.assertFalse(_structural_risky_match("cat ~/.ssh/id_dsa.pub"))


class EnvTemplateEdgeCaseTests(unittest.TestCase):
    """Edge cases for .env template exclusion pattern."""

    def test_cat_dot_env_IS_risky(self):
        """Plain .env is a real secrets file."""
        self.assertTrue(_structural_risky_match("cat .env"))

    def test_cat_dot_env_local_IS_risky(self):
        """.env.local is a real secrets file."""
        self.assertTrue(_structural_risky_match("cat .env.local"))

    def test_cat_dot_env_production_IS_risky(self):
        """.env.production is a real secrets file."""
        self.assertTrue(_structural_risky_match("cat .env.production"))

    def test_cat_dot_env_development_IS_risky(self):
        """.env.development is a real secrets file."""
        self.assertTrue(_structural_risky_match("cat .env.development"))

    def test_cat_dot_env_example_is_NOT_risky(self):
        """.env.example is a template."""
        self.assertFalse(_structural_risky_match("cat .env.example"))

    def test_cat_dot_env_sample_is_NOT_risky(self):
        """.env.sample is a template."""
        self.assertFalse(_structural_risky_match("cat .env.sample"))

    def test_cat_dot_env_template_is_NOT_risky(self):
        """.env.template is a template."""
        self.assertFalse(_structural_risky_match("cat .env.template"))

    def test_cat_dot_env_dist_is_NOT_risky(self):
        """.env.dist is a template."""
        self.assertFalse(_structural_risky_match("cat .env.dist"))


class CurlAuthPatternTests(unittest.TestCase):
    """Tests for curl authentication header/flag detection."""

    def test_curl_with_user_flag_IS_risky(self):
        """curl -u user:pass sends credentials."""
        self.assertTrue(_structural_risky_match("curl -u user:pass https://api.example.com"))

    def test_curl_with_user_long_flag_IS_risky(self):
        """curl --user sends credentials."""
        self.assertTrue(_structural_risky_match("curl --user user:pass https://api.example.com"))

    def test_curl_with_oauth2_bearer_IS_risky(self):
        """curl --oauth2-bearer sends a token."""
        self.assertTrue(_structural_risky_match("curl --oauth2-bearer abc123 https://api.example.com"))

    def test_curl_with_authorization_header_IS_risky(self):
        """curl -H Authorization header sends credentials."""
        self.assertTrue(_structural_risky_match('curl -H "Authorization: Bearer abc123" https://api.example.com'))

    def test_curl_with_x_api_key_header_IS_risky(self):
        """curl -H X-API-Key header sends an API key."""
        self.assertTrue(_structural_risky_match('curl -H "X-API-Key: abc123" https://api.example.com'))

    def test_curl_with_x_api_key_lowercase_IS_risky(self):
        """curl -H x-api-key header (lowercase) sends an API key."""
        self.assertTrue(_structural_risky_match("curl -H 'x-api-key: abc123' https://api.example.com"))

    def test_curl_without_auth_flags_is_NOT_risky(self):
        """Normal curl without auth is not risky."""
        self.assertFalse(_structural_risky_match("curl https://api.example.com/status"))

    def test_curl_with_content_type_header_is_NOT_risky(self):
        """curl -H Content-Type is not risky."""
        self.assertFalse(_structural_risky_match('curl -H "Content-Type: application/json" https://api'))

    def test_curl_with_accept_header_is_NOT_risky(self):
        """curl -H Accept is not risky."""
        self.assertFalse(_structural_risky_match('curl -H "Accept: text/html" https://api'))

    # ===== Curl token endpoint false positives =====

    def test_curl_api_token_refresh_is_NOT_risky(self):
        """curl to /api/token/refresh is an API endpoint, not secret extraction."""
        self.assertFalse(_structural_risky_match("curl http://localhost:8000/api/token/refresh"))

    def test_curl_api_key_validate_is_NOT_risky(self):
        """curl to /api_key/validate is validation, not extraction."""
        self.assertFalse(_structural_risky_match("curl http://localhost:8000/api_key/validate"))

    def test_curl_query_param_token_IS_risky(self):
        """curl with ?token=abc in query string is risky."""
        self.assertTrue(_structural_risky_match("curl http://example.com?token=abc123"))

    def test_curl_terminal_secret_IS_risky(self):
        """curl to /secret endpoint is risky."""
        self.assertTrue(_structural_risky_match("curl http://example.com/secret"))


if __name__ == "__main__":
    unittest.main()
