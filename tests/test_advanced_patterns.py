"""
Tests for advanced command patterns: inline env vars, find -exec,
input redirection, and find metadata exclusion.
"""
import unittest
from unittest.mock import patch

from privacy_router.hook_runner import _structural_risky_match, _is_metadata_command, handle_pre_bash


class InlineEnvVarTests(unittest.TestCase):
    """Tests for inline environment variable assignment with secrets."""

    # ===== TRUE POSITIVES =====

    def test_api_key_inline(self):
        self.assertTrue(_structural_risky_match("API_KEY=sk-abc123 python app.py"))

    def test_secret_inline(self):
        self.assertTrue(_structural_risky_match("SECRET=abc node server.js"))

    def test_db_password_inline(self):
        self.assertTrue(_structural_risky_match("DB_PASSWORD=pass123 psql"))

    def test_aws_secret_key_inline(self):
        self.assertTrue(_structural_risky_match("AWS_SECRET_ACCESS_KEY=abc aws s3 ls"))

    def test_token_inline(self):
        self.assertTrue(_structural_risky_match("AUTH_TOKEN=xyz123 curl http://api"))

    def test_credentials_inline(self):
        self.assertTrue(_structural_risky_match("GH_CREDENTIALS=pat python deploy.py"))

    def test_api_key_no_prefix(self):
        self.assertTrue(_structural_risky_match("APIKEY=abc123 node app.js"))

    # ===== FALSE POSITIVES (normal env vars) =====

    def test_debug_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("DEBUG=1 python app.py"))

    def test_node_env_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("NODE_ENV=production node app.js"))

    def test_term_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("TERM=xterm vim file.txt"))

    def test_home_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("HOME=/tmp echo test"))

    def test_path_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("PATH=/usr/bin:/bin ls"))

    def test_ci_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("CI=true pytest"))

    def test_standalone_assignment_is_NOT_risky(self):
        """Just an assignment without a following command."""
        self.assertFalse(_structural_risky_match("API_KEY=abc123"))

    # ===== Issue: compound inline secrets =====

    def test_cd_then_inline_secret(self):
        """cd app && API_KEY=x python app.py — from issue report."""
        self.assertTrue(_structural_risky_match("cd app && API_KEY=x python app.py"))

    def test_env_prefix_inline_secret(self):
        """env API_KEY=x python app.py — env wrapper."""
        self.assertTrue(_structural_risky_match("env API_KEY=x python app.py"))

    def test_export_secret(self):
        """export API_KEY=x && python app.py — export persists secret."""
        self.assertTrue(_structural_risky_match("export API_KEY=x && python app.py"))

    def test_export_secret_standalone(self):
        """export SECRET=abc — standalone export."""
        self.assertTrue(_structural_risky_match("export SECRET=abc"))

    def test_export_normal_var_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("export PATH=/usr/bin"))

    def test_export_node_env_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("export NODE_ENV=production"))


class FindExecTests(unittest.TestCase):
    """Tests for find -exec/xargs reading sensitive files."""

    def test_find_exec_cat_env(self):
        self.assertTrue(_structural_risky_match('find . -name "*.env" -exec cat {} +'))

    def test_find_exec_cat_key(self):
        self.assertTrue(_structural_risky_match('find . -name "*.key" -exec cat {} +'))

    def test_find_exec_cat_pem(self):
        self.assertTrue(_structural_risky_match('find . -name "*.pem" -exec cat {} +'))

    def test_find_exec_cat_secret(self):
        self.assertTrue(_structural_risky_match('find . -name "*.secret" -exec cat {} +'))

    def test_find_exec_cat_py_is_NOT_risky(self):
        """Finding and catting .py files is not risky."""
        self.assertFalse(_structural_risky_match('find . -name "*.py" -exec cat {} +'))

    def test_find_exec_cat_txt_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match('find . -name "*.txt" -exec cat {} +'))

    def test_find_exec_head_key(self):
        """find -exec head on .key files — from issue report."""
        self.assertTrue(_structural_risky_match('find . -name "*.key" -exec head {} +'))

    def test_find_exec_tail_env(self):
        self.assertTrue(_structural_risky_match('find . -name "*.env" -exec tail {} +'))


class FindMetadataExclusionTests(unittest.TestCase):
    """Tests for find -exec NOT being classified as metadata."""

    def test_plain_find_is_metadata(self):
        self.assertTrue(_is_metadata_command('find . -name "*.py"'))

    def test_find_type_is_metadata(self):
        self.assertTrue(_is_metadata_command("find . -type f"))

    def test_find_exec_is_NOT_metadata(self):
        """find -exec runs subcommands — output is not just file listing."""
        self.assertFalse(_is_metadata_command('find . -name "*.key" -exec cat {} +'))

    def test_find_execdir_is_NOT_metadata(self):
        self.assertFalse(_is_metadata_command('find . -execdir cat {} \\;'))

    def test_find_ok_is_NOT_metadata(self):
        self.assertFalse(_is_metadata_command('find . -ok rm {} \\;'))


class InputRedirectionTests(unittest.TestCase):
    """Tests for input redirection from sensitive files."""

    def test_redirect_from_env(self):
        self.assertTrue(_structural_risky_match("python3 < .env"))

    def test_redirect_from_ssh_key(self):
        self.assertTrue(_structural_risky_match("wc -l < ~/.ssh/id_rsa"))

    def test_redirect_from_aws_creds(self):
        self.assertTrue(_structural_risky_match("cat < ~/.aws/credentials"))

    def test_redirect_from_netrc(self):
        self.assertTrue(_structural_risky_match("cat < ~/.netrc"))

    def test_redirect_from_normal_file_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("python3 < script.py"))

    def test_redirect_from_txt_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("wc -l < data.txt"))

    def test_redirect_from_absolute_env_path(self):
        """python < /app/.env — from issue report."""
        self.assertTrue(_structural_risky_match("python < /app/.env"))

    def test_redirect_from_env_example_is_NOT_risky(self):
        """Redirect from .env.example template is not risky."""
        self.assertFalse(_structural_risky_match("python < .env.example"))


class InterpreterSensitiveReadTests(unittest.TestCase):
    """Interpreter inline-code forms that read sensitive files are risky."""

    def test_python_heredoc_dash_reads_env(self):
        command = "python - <<'PY'\nprint(open('.env').read())\nPY"
        self.assertTrue(_structural_risky_match(command))

    def test_python_heredoc_reads_env_with_pathlib(self):
        command = "python <<'PY'\nfrom pathlib import Path\nprint(Path('.env').read_text())\nPY"
        self.assertTrue(_structural_risky_match(command))

    def test_node_print_flag_reads_env(self):
        self.assertTrue(_structural_risky_match(
            'node -p \'require("fs").readFileSync(".env", "utf8")\''
        ))

    def test_perl_ne_reads_env_argument(self):
        self.assertTrue(_structural_risky_match("perl -ne 'print' .env"))

    def test_python_script_invocation_is_not_structurally_risky(self):
        self.assertFalse(_structural_risky_match("python manage.py check"))


class IntegrationTests(unittest.TestCase):
    """Integration tests through handle_pre_bash."""

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    def test_inline_secret_intercepted(self, _cfg, _audit):
        result = handle_pre_bash({
            "tool_input": {"command": "API_KEY=sk-abc123 python app.py"}
        })
        self.assertEqual(result["decision"], "block")

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    def test_find_exec_env_intercepted(self, _cfg, _audit):
        result = handle_pre_bash({
            "tool_input": {"command": 'find . -name "*.env" -exec cat {} +'}
        })
        self.assertEqual(result["decision"], "block")

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    def test_normal_env_var_passes(self, _cfg, _audit):
        result = handle_pre_bash({
            "tool_input": {"command": "DEBUG=1 python app.py"}
        })
        self.assertEqual(result, {})


if __name__ == "__main__":
    unittest.main()
