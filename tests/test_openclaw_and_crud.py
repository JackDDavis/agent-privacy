"""
Tests for OpenClaw control command detection and CRUD edge cases.

Focuses on:
- OpenClaw commands correctly identified and exempted
- ps -ef with process name filtering
- CRUD classification edge cases with wrappers and compound commands
"""
import os
import unittest

from privacy_router.hook_policy import (
    is_openclaw_control_command,
    classify_crud_operation,
)


class OpenClawControlCommandTests(unittest.TestCase):
    """Tests for is_openclaw_control_command."""

    # ===== TRUE POSITIVES =====

    def test_openclaw_agent(self):
        self.assertTrue(is_openclaw_control_command("openclaw agent"))

    def test_openclaw_doctor(self):
        self.assertTrue(is_openclaw_control_command("openclaw doctor"))

    def test_openclaw_gateway(self):
        self.assertTrue(is_openclaw_control_command("openclaw gateway"))

    def test_openclaw_sessions(self):
        self.assertTrue(is_openclaw_control_command("openclaw sessions"))

    def test_ps_ef_with_openclaw(self):
        self.assertTrue(is_openclaw_control_command("ps -ef | grep openclaw"))

    def test_ps_ef_with_ollama(self):
        self.assertTrue(is_openclaw_control_command("ps -ef | grep ollama"))

    def test_ps_ef_with_node(self):
        self.assertTrue(is_openclaw_control_command("ps -ef | grep node"))

    # ===== FALSE POSITIVES (should NOT be openclaw control) =====

    def test_cat_not_openclaw(self):
        self.assertFalse(is_openclaw_control_command("cat file.txt"))

    def test_grep_not_openclaw(self):
        self.assertFalse(is_openclaw_control_command("grep pattern file.txt"))

    def test_openclaw_alone_not_control(self):
        """Just 'openclaw' without a subcommand is not a control command."""
        self.assertFalse(is_openclaw_control_command("openclaw"))

    def test_ps_ef_without_relevant_process(self):
        """ps -ef without openclaw/ollama/node should not match."""
        self.assertFalse(is_openclaw_control_command("ps -ef | grep python"))

    def test_echo_openclaw_not_control(self):
        """echo with openclaw in text is not a control command."""
        self.assertFalse(is_openclaw_control_command("echo openclaw agent"))

    # ===== WRAPPER SUPPORT =====

    def test_rtk_openclaw_agent_with_wrapper(self):
        old = os.environ.get("PRIVACY_COMMAND_WRAPPERS", "")
        try:
            os.environ["PRIVACY_COMMAND_WRAPPERS"] = "rtk"
            self.assertTrue(is_openclaw_control_command("rtk openclaw agent"))
        finally:
            if old:
                os.environ["PRIVACY_COMMAND_WRAPPERS"] = old
            else:
                os.environ.pop("PRIVACY_COMMAND_WRAPPERS", None)


class CrudClassificationWrapperTests(unittest.TestCase):
    """CRUD classification with command wrappers."""

    def test_rtk_cat_is_read(self):
        old = os.environ.get("PRIVACY_COMMAND_WRAPPERS", "")
        try:
            os.environ["PRIVACY_COMMAND_WRAPPERS"] = "rtk"
            self.assertEqual(classify_crud_operation("rtk cat file.txt"), "read")
        finally:
            if old:
                os.environ["PRIVACY_COMMAND_WRAPPERS"] = old
            else:
                os.environ.pop("PRIVACY_COMMAND_WRAPPERS", None)

    def test_rtk_git_commit_is_write(self):
        old = os.environ.get("PRIVACY_COMMAND_WRAPPERS", "")
        try:
            os.environ["PRIVACY_COMMAND_WRAPPERS"] = "rtk"
            self.assertEqual(classify_crud_operation("rtk git commit -m 'fix'"), "write")
        finally:
            if old:
                os.environ["PRIVACY_COMMAND_WRAPPERS"] = old
            else:
                os.environ.pop("PRIVACY_COMMAND_WRAPPERS", None)

    def test_rtk_pytest_is_execute(self):
        old = os.environ.get("PRIVACY_COMMAND_WRAPPERS", "")
        try:
            os.environ["PRIVACY_COMMAND_WRAPPERS"] = "rtk"
            self.assertEqual(classify_crud_operation("rtk pytest tests/"), "execute")
        finally:
            if old:
                os.environ["PRIVACY_COMMAND_WRAPPERS"] = old
            else:
                os.environ.pop("PRIVACY_COMMAND_WRAPPERS", None)

    def test_double_wrapped_command(self):
        """Command wrapped twice (unlikely but should not crash)."""
        old = os.environ.get("PRIVACY_COMMAND_WRAPPERS", "")
        try:
            os.environ["PRIVACY_COMMAND_WRAPPERS"] = "rtk,env"
            self.assertEqual(classify_crud_operation("rtk env cat file.txt"), "read")
        finally:
            if old:
                os.environ["PRIVACY_COMMAND_WRAPPERS"] = old
            else:
                os.environ.pop("PRIVACY_COMMAND_WRAPPERS", None)

    def test_no_wrapper_configured(self):
        """When no wrappers configured, rtk prefix makes command unknown."""
        old = os.environ.get("PRIVACY_COMMAND_WRAPPERS", "")
        try:
            os.environ["PRIVACY_COMMAND_WRAPPERS"] = ""
            self.assertEqual(classify_crud_operation("rtk cat file.txt"), "unknown")
        finally:
            if old:
                os.environ["PRIVACY_COMMAND_WRAPPERS"] = old
            else:
                os.environ.pop("PRIVACY_COMMAND_WRAPPERS", None)


class CrudPipeAndCompoundTests(unittest.TestCase):
    """CRUD classification for piped and compound shell commands."""

    def test_simple_cat_is_read(self):
        self.assertEqual(classify_crud_operation("cat file.txt"), "read")

    def test_git_diff_piped_to_grep(self):
        """git diff | grep — pipe includes a read command (grep), so classified as read."""
        self.assertEqual(classify_crud_operation("git diff | grep pattern"), "read")

    def test_echo_piped_to_tee(self):
        """echo is write — classified by leading command."""
        self.assertEqual(classify_crud_operation("echo hello | tee output.txt"), "write")


if __name__ == "__main__":
    unittest.main()
