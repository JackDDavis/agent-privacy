"""
Tests for extended sensitive file detection: diff, less, more, awk + /etc/shadow.

These extend the structural risky match to cover commands beyond cat that
can read sensitive files.
"""
import unittest
from unittest.mock import patch

from privacy_router.hook_runner import _structural_risky_match, handle_pre_bash


class DiffSensitiveFileTests(unittest.TestCase):
    """Tests for diff with sensitive files."""

    def test_diff_env_is_risky(self):
        self.assertTrue(_structural_risky_match("diff .env .env.backup"))

    def test_diff_env_local_is_risky(self):
        self.assertTrue(_structural_risky_match("diff .env.local .env.production"))

    def test_diff_env_example_vs_template_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("diff .env.example .env.template"))

    def test_diff_normal_files_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("diff old.txt new.txt"))

    def test_diff_pem_is_risky(self):
        self.assertTrue(_structural_risky_match("diff old.pem new.pem"))

    def test_diff_ssh_key_is_risky(self):
        self.assertTrue(_structural_risky_match("diff ~/.ssh/id_rsa backup_key"))


class LessMoreSensitiveFileTests(unittest.TestCase):
    """Tests for less/more with sensitive files."""

    def test_less_env_is_risky(self):
        self.assertTrue(_structural_risky_match("less .env"))

    def test_more_env_production_is_risky(self):
        self.assertTrue(_structural_risky_match("more .env.production"))

    def test_less_pem_is_risky(self):
        self.assertTrue(_structural_risky_match("less cert.pem"))

    def test_less_readme_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("less README.md"))

    def test_more_log_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("more app.log"))


class AwkSensitiveFileTests(unittest.TestCase):
    """Tests for awk with sensitive files."""

    def test_awk_env_is_risky(self):
        self.assertTrue(_structural_risky_match("awk '{print}' .env"))

    def test_awk_pem_is_risky(self):
        self.assertTrue(_structural_risky_match("awk '{print $1}' server.pem"))

    def test_awk_normal_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("awk '{print $1}' data.csv"))


class EtcShadowPasswdTests(unittest.TestCase):
    """Tests for /etc/shadow and /etc/passwd detection."""

    def test_cat_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("cat /etc/shadow"))

    def test_head_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("head /etc/shadow"))

    def test_tail_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("tail /etc/shadow"))

    def test_awk_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("awk -F: '{print $1}' /etc/shadow"))

    def test_grep_etc_passwd_is_risky(self):
        self.assertTrue(_structural_risky_match("grep root /etc/passwd"))

    def test_rg_etc_passwd_is_risky(self):
        self.assertTrue(_structural_risky_match("rg root /etc/passwd"))

    def test_sed_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("sed -n '1,5p' /etc/shadow"))

    def test_diff_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("diff /etc/shadow /etc/shadow.bak"))

    def test_less_etc_passwd_is_risky(self):
        self.assertTrue(_structural_risky_match("less /etc/passwd"))

    def test_cat_etc_hostname_is_NOT_risky(self):
        """Other /etc files are not sensitive."""
        self.assertFalse(_structural_risky_match("cat /etc/hostname"))

    def test_cat_etc_resolv_conf_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("cat /etc/resolv.conf"))


class PreBashExtendedIntegration(unittest.TestCase):
    """Integration tests for new structural patterns through handle_pre_bash."""

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    @patch("privacy_router.hook_runner.route_handoff", return_value="Handled.")
    def test_diff_env_intercepted(self, _route, _cfg, _audit):
        result = handle_pre_bash({"tool_input": {"command": "diff .env .env.backup"}})
        self.assertIn("stopReason", result)

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    @patch("privacy_router.hook_runner.route_handoff", return_value="Handled.")
    def test_awk_etc_shadow_intercepted(self, _route, _cfg, _audit):
        result = handle_pre_bash({"tool_input": {"command": "awk -F: '{print}' /etc/shadow"}})
        self.assertIn("stopReason", result)

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    @patch("privacy_router.hook_runner.scan_text")
    def test_diff_normal_not_intercepted(self, _scan, _cfg, _audit):
        _scan.return_value = _make_clean_scan()
        result = handle_pre_bash({"tool_input": {"command": "diff file1.txt file2.txt"}})
        self.assertEqual(result, {})


def _make_clean_scan():
    from privacy_router.hook_policy import FilterScanResult
    return FilterScanResult(
        original="sample", redacted="sample",
        spans=[], changed=False,
        safe_path_ranges=[], url_replacements=[],
    )


if __name__ == "__main__":
    unittest.main()
