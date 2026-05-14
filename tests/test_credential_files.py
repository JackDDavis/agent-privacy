"""
Tests for well-known credential file detection.

These are files that commonly contain credentials and should be
intercepted by the structural risky match.
"""
import unittest

from privacy_router.hook_runner import _structural_risky_match


class CredentialFileTests(unittest.TestCase):
    """Tests for well-known credential file patterns."""

    # ===== AWS =====
    def test_aws_credentials(self):
        self.assertTrue(_structural_risky_match("cat ~/.aws/credentials"))

    def test_head_aws_credentials(self):
        self.assertTrue(_structural_risky_match("head ~/.aws/credentials"))

    def test_aws_config_is_NOT_risky(self):
        """AWS config (region/output settings) is not credentials."""
        self.assertFalse(_structural_risky_match("cat ~/.aws/config"))

    # ===== Network auth =====
    def test_netrc(self):
        self.assertTrue(_structural_risky_match("cat ~/.netrc"))

    def test_pgpass(self):
        self.assertTrue(_structural_risky_match("cat ~/.pgpass"))

    def test_my_cnf(self):
        self.assertTrue(_structural_risky_match("cat ~/.my.cnf"))

    # ===== Package manager credentials =====
    def test_npmrc(self):
        self.assertTrue(_structural_risky_match("cat ~/.npmrc"))

    def test_pypirc(self):
        self.assertTrue(_structural_risky_match("cat ~/.pypirc"))

    # ===== Docker =====
    def test_docker_config(self):
        self.assertTrue(_structural_risky_match("cat ~/.docker/config.json"))

    # ===== Commands beyond cat =====
    def test_less_netrc(self):
        self.assertTrue(_structural_risky_match("less ~/.netrc"))

    def test_diff_aws_credentials(self):
        self.assertTrue(_structural_risky_match("diff ~/.aws/credentials ~/.aws/credentials.bak"))

    def test_tail_pgpass(self):
        self.assertTrue(_structural_risky_match("tail ~/.pgpass"))

    # ===== NOT credential files =====
    def test_bashrc_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("cat ~/.bashrc"))

    def test_profile_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("cat ~/.profile"))

    def test_gitconfig_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("cat ~/.gitconfig"))

    def test_ssh_config_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("cat ~/.ssh/config"))

    def test_vimrc_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("cat ~/.vimrc"))

    # ===== Infrastructure credential files =====
    def test_kube_config(self):
        self.assertTrue(_structural_risky_match("cat ~/.kube/config"))

    def test_azure_access_tokens(self):
        self.assertTrue(_structural_risky_match("cat ~/.azure/accessTokens.json"))

    def test_gcloud_credentials(self):
        self.assertTrue(_structural_risky_match("cat ~/.config/gcloud/credentials.db"))

    def test_terraform_credentials(self):
        self.assertTrue(_structural_risky_match("cat ~/.terraform.d/credentials.tfrc.json"))

    def test_kube_cache_is_NOT_risky(self):
        """~/.kube/cache is not credentials."""
        self.assertFalse(_structural_risky_match("cat ~/.kube/cache/something"))


if __name__ == "__main__":
    unittest.main()
