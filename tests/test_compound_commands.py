"""
Tests for compound command handling (&&, ||, ;, |).

Ensures the privacy filter correctly handles chains where a benign
first command is followed by a sensitive second command.
"""
import unittest
from unittest.mock import patch

from privacy_router.hook_runner import _structural_risky_match, _is_metadata_command, handle_pre_bash
from privacy_router.hook_policy import (
    classify_crud_operation,
    _is_verification_command,
    _is_secret_search,
    _split_compound_command,
)


class SplitCompoundCommandTests(unittest.TestCase):
    """Tests for _split_compound_command."""

    def test_simple_command(self):
        self.assertEqual(_split_compound_command("cat file.txt"), ["cat file.txt"])

    def test_and_chain(self):
        self.assertEqual(_split_compound_command("echo ok && cat .env"), ["echo ok", "cat .env"])

    def test_or_chain(self):
        self.assertEqual(_split_compound_command("true || cat .env"), ["true", "cat .env"])

    def test_semicolon_chain(self):
        self.assertEqual(_split_compound_command("echo ok; cat .env"), ["echo ok", "cat .env"])

    def test_pipe(self):
        self.assertEqual(_split_compound_command("git diff | grep pattern"), ["git diff", "grep pattern"])

    def test_triple_chain(self):
        result = _split_compound_command("cd /tmp && mkdir out && cat .env")
        self.assertEqual(len(result), 3)

    def test_empty(self):
        self.assertEqual(_split_compound_command(""), [])

    def test_whitespace(self):
        self.assertEqual(_split_compound_command("   "), [])

    # ===== Quote-aware splitting =====

    def test_double_quoted_and_not_split(self):
        """Operators inside double quotes are not separators."""
        result = _split_compound_command('echo "hello && world"')
        self.assertEqual(result, ['echo "hello && world"'])

    def test_single_quoted_and_not_split(self):
        """Operators inside single quotes are not separators."""
        result = _split_compound_command("echo 'hello && world'")
        self.assertEqual(result, ["echo 'hello && world'"])

    def test_quoted_semicolon_not_split(self):
        result = _split_compound_command('echo "a;b"')
        self.assertEqual(result, ['echo "a;b"'])

    def test_quoted_pipe_not_split(self):
        """grep pattern with | inside quotes should not split."""
        result = _split_compound_command('grep "a|b" file.txt')
        self.assertEqual(result, ['grep "a|b" file.txt'])

    def test_real_operator_after_quoted_string(self):
        """Split on real && outside quotes."""
        result = _split_compound_command('echo "a;b" && cat .env')
        self.assertEqual(len(result), 2)
        self.assertEqual(result[1], "cat .env")

    def test_escaped_quote_not_closing(self):
        """Escaped quote inside string does not close the quote."""
        result = _split_compound_command(r'echo "hello \" && world" && cat file')
        self.assertEqual(len(result), 2)


class CompoundCrudTests(unittest.TestCase):
    """CRUD classification for compound commands."""

    def test_write_then_read_is_read(self):
        """write && read → read (most sensitive wins)."""
        self.assertEqual(classify_crud_operation("mkdir -p /tmp && cat file.txt"), "read")

    def test_write_then_write_is_write(self):
        self.assertEqual(classify_crud_operation("mkdir -p /tmp && touch file.txt"), "write")

    def test_read_then_write_is_read(self):
        self.assertEqual(classify_crud_operation("cat file.txt && rm file.txt"), "read")

    def test_execute_then_read_is_read(self):
        self.assertEqual(classify_crud_operation("python setup.py && cat output.txt"), "read")

    def test_pipe_read_to_read(self):
        self.assertEqual(classify_crud_operation("cat file.txt | grep pattern"), "read")

    def test_npm_install_then_cat_env(self):
        """npm install (write) && cat .env (read) → read."""
        self.assertEqual(classify_crud_operation("npm install && cat .env"), "read")


class CompoundMetadataTests(unittest.TestCase):
    """Metadata detection for compound commands."""

    def test_all_metadata_is_metadata(self):
        self.assertTrue(_is_metadata_command("git status && git log"))

    def test_metadata_then_read_is_NOT_metadata(self):
        """ls && cat → not all metadata."""
        self.assertFalse(_is_metadata_command("ls -la && cat .env"))

    def test_metadata_then_grep_shadow_is_NOT_metadata(self):
        self.assertFalse(_is_metadata_command("ls && grep root /etc/shadow"))

    def test_pipe_metadata_to_metadata(self):
        """git log | grep — wait, grep is NOT metadata. So this is False."""
        self.assertFalse(_is_metadata_command("git log | grep author"))

    def test_single_metadata(self):
        self.assertTrue(_is_metadata_command("git status"))

    def test_docker_ps_and_images(self):
        self.assertTrue(_is_metadata_command("docker ps && docker images"))


class CompoundVerificationTests(unittest.TestCase):
    """Verification detection for compound commands."""

    def test_all_verification_is_verification(self):
        self.assertTrue(_is_verification_command("pytest && ruff check"))

    def test_verification_then_cat_is_NOT_verification(self):
        self.assertFalse(_is_verification_command("pytest && cat .env"))

    def test_verification_then_echo_is_NOT_verification(self):
        self.assertFalse(_is_verification_command("pytest; echo done"))

    def test_single_verification(self):
        self.assertTrue(_is_verification_command("pytest tests/"))


class CompoundStructuralRiskyTests(unittest.TestCase):
    """Structural risky match for compound commands."""

    def test_benign_then_cat_env(self):
        self.assertTrue(_structural_risky_match("echo ok && cat .env"))

    def test_benign_then_cat_ssh_key(self):
        self.assertTrue(_structural_risky_match("cd /tmp && cat ~/.ssh/id_rsa"))

    def test_benign_then_rg_secret(self):
        """rg secret in second sub-command should be caught."""
        self.assertTrue(_structural_risky_match("cd /tmp && rg secret /etc/"))

    def test_benign_then_grep_password(self):
        self.assertTrue(_structural_risky_match("echo ok && grep password /etc/shadow"))

    def test_all_benign(self):
        self.assertFalse(_structural_risky_match("echo ok && echo done"))

    def test_benign_then_curl_auth(self):
        self.assertTrue(_structural_risky_match('echo ok && curl -u user:pass https://api'))


class CompoundSecretSearchTests(unittest.TestCase):
    """Secret search detection for compound commands."""

    def test_mkdir_then_rg_secret(self):
        self.assertTrue(_is_secret_search("mkdir -p /tmp && rg secret /etc/"))

    def test_cd_then_rg_token(self):
        self.assertTrue(_is_secret_search("cd /src && rg token ."))

    def test_rg_TODO_then_rg_secret(self):
        """Second rg is a secret search."""
        self.assertTrue(_is_secret_search("rg TODO . && rg secret ."))

    def test_no_secret_search_chain(self):
        self.assertFalse(_is_secret_search("echo ok && cat file.txt"))


class CompoundPreBashIntegrationTests(unittest.TestCase):
    """Integration tests for compound commands through handle_pre_bash."""

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    @patch("privacy_router.hook_runner.route_handoff", return_value="Handled.")
    def test_mkdir_then_cat_env_intercepted(self, _route, _cfg, _audit):
        """mkdir && cat .env — intercepted by structural match."""
        result = handle_pre_bash({"tool_input": {"command": "mkdir -p /tmp && cat .env"}})
        self.assertIn("stopReason", result)

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    @patch("privacy_router.hook_runner.route_handoff", return_value="Handled.")
    def test_echo_then_rg_secret_intercepted(self, _route, _cfg, _audit):
        """echo && rg secret — intercepted."""
        result = handle_pre_bash({"tool_input": {"command": "echo ok && rg secret /etc/"}})
        self.assertIn("stopReason", result)

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    def test_benign_chain_passes(self, _cfg, _audit):
        """echo && echo — all benign, passes without scan."""
        result = handle_pre_bash({"tool_input": {"command": "echo ok && echo done"}})
        self.assertEqual(result, {})


if __name__ == "__main__":
    unittest.main()
