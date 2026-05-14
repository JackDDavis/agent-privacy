"""
Tests for _is_native_read, _resolve_agent_command, and _is_openclaw_invocation.

These internal helpers affect policy decisions and should be well-tested.
"""
import unittest
from pathlib import Path

_HOME = str(Path.home())
from unittest.mock import patch

from privacy_router.hook_policy import (
    _is_native_read,
    _resolve_agent_command,
    _is_openclaw_invocation,
)


class IsNativeReadTests(unittest.TestCase):
    """Tests for _is_native_read — synthesized native read commands."""

    def test_read_path_is_native_read(self):
        """Synthesized 'read /path' command IS native read."""
        self.assertTrue(_is_native_read(f"read {_HOME}/file.txt"))

    def test_read_with_trusted_path(self):
        self.assertTrue(_is_native_read(f"read {_HOME}/.openclaw/workspace/config.yaml"))

    def test_cat_is_NOT_native_read(self):
        """cat is a bounded read, not a native read."""
        self.assertFalse(_is_native_read("cat file.txt"))

    def test_head_is_NOT_native_read(self):
        self.assertFalse(_is_native_read("head file.txt"))

    def test_grep_is_NOT_native_read(self):
        self.assertFalse(_is_native_read("grep pattern file"))

    def test_empty_is_NOT_native_read(self):
        self.assertFalse(_is_native_read(""))

    def test_read_alone_is_native_read(self):
        """Just 'read' without path is still classified as native read."""
        self.assertTrue(_is_native_read("read"))


class ResolveAgentCommandTests(unittest.TestCase):
    """Tests for _resolve_agent_command."""

    def test_empty_command(self):
        self.assertEqual(_resolve_agent_command([]), [])

    def test_non_openclaw_command(self):
        """Non-openclaw commands pass through unchanged."""
        cmd = ["/usr/bin/python3", "script.py"]
        self.assertEqual(_resolve_agent_command(cmd), cmd)

    @patch("shutil.which", return_value="/usr/local/bin/openclaw")
    def test_openclaw_resolves_via_which(self, mock_which):
        """openclaw command resolves via shutil.which."""
        result = _resolve_agent_command(["openclaw", "agent", "--agent", "main"])
        self.assertEqual(result[0], "/usr/local/bin/openclaw")
        self.assertEqual(result[1:], ["agent", "--agent", "main"])

    @patch("shutil.which", return_value=None)
    def test_openclaw_fallback_when_not_found(self, mock_which):
        """When openclaw not in PATH, original command passes through."""
        result = _resolve_agent_command(["openclaw", "agent"])
        self.assertEqual(result, ["openclaw", "agent"])


class IsOpenclawInvocationTests(unittest.TestCase):
    """Tests for _is_openclaw_invocation."""

    def test_openclaw_binary(self):
        self.assertTrue(_is_openclaw_invocation(["openclaw", "agent"]))

    def test_openclaw_full_path(self):
        self.assertTrue(_is_openclaw_invocation(["/usr/local/bin/openclaw", "agent"]))

    def test_non_openclaw(self):
        self.assertFalse(_is_openclaw_invocation(["python3", "script.py"]))

    def test_empty_command(self):
        self.assertFalse(_is_openclaw_invocation([]))


if __name__ == "__main__":
    unittest.main()
