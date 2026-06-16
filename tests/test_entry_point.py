"""
Tests for hook_runner main() entry point and build_handoff_message.

These test the actual CLI interface used by hook adapters:
- main() argument parsing
- JSON output format
- Error handling in main()
- build_handoff_message formatting
"""
import json
import unittest
from io import StringIO
from unittest.mock import patch

from privacy_router.hook_policy import (
    build_handoff_message,
    _extract_openclaw_text,
)
from privacy_router.hook_runner import main


class BuildHandoffMessageTests(unittest.TestCase):
    """Tests for build_handoff_message formatting."""

    def test_basic_message(self):
        msg = build_handoff_message(
            source="file_content",
            command="cat notes.txt",
            content="Hello world",
            reason="test reason",
        )
        self.assertIn("A2A Request:", msg)
        self.assertIn("file_content", msg)
        self.assertIn("cat notes.txt", msg)
        self.assertIn("Hello world", msg)
        self.assertIn("test reason", msg)

    def test_no_command(self):
        msg = build_handoff_message(
            source="prompt",
            command="",
            content="user prompt",
            reason="sensitive",
        )
        self.assertIn("(none)", msg)

    def test_content_preserved(self):
        """Content should be preserved verbatim."""
        content = "Line 1\nLine 2\nLine 3"
        msg = build_handoff_message(
            source="file_content",
            command="cat f",
            content=content,
            reason="r",
        )
        self.assertIn(content, msg)


class ExtractOpenclawTextTests(unittest.TestCase):
    """Tests for _extract_openclaw_text parsing."""

    def test_string_passthrough(self):
        self.assertEqual(_extract_openclaw_text("hello"), "hello")

    def test_list_joins(self):
        result = _extract_openclaw_text(["line1", "line2"])
        self.assertIn("line1", result)
        self.assertIn("line2", result)

    def test_dict_with_text_key(self):
        result = _extract_openclaw_text({"text": "content"})
        self.assertEqual(result, "content")

    def test_dict_with_reply_key(self):
        result = _extract_openclaw_text({"reply": "response"})
        self.assertEqual(result, "response")

    def test_dict_with_payloads(self):
        result = _extract_openclaw_text({"payloads": [{"text": "nested"}]})
        self.assertEqual(result, "nested")

    def test_nested_dict_fallback(self):
        result = _extract_openclaw_text({"unknown_key": "value"})
        self.assertIn("unknown_key", result)  # Falls back to JSON

    def test_number(self):
        result = _extract_openclaw_text(42)
        self.assertEqual(result, "42")

    def test_none(self):
        result = _extract_openclaw_text(None)
        self.assertEqual(result, "None")

    def test_empty_list(self):
        result = _extract_openclaw_text([])
        self.assertEqual(result, "")

    def test_empty_dict(self):
        result = _extract_openclaw_text({})
        self.assertIn("{}", result)


class MainEntryPointTests(unittest.TestCase):
    """Tests for the main() entry point used by hook adapters."""

    @patch("sys.argv", ["hook_runner", "prompt", '{"prompt": ""}'])
    @patch("sys.stdout", new_callable=StringIO)
    def test_empty_prompt(self, mock_stdout):
        with self.assertRaises(SystemExit) as ctx:
            main()
        self.assertEqual(ctx.exception.code, 0)
        output = mock_stdout.getvalue().strip()
        # Empty prompt → {} (empty dict)
        if output:
            result = json.loads(output)
            self.assertIsInstance(result, dict)

    @patch("sys.argv", ["hook_runner"])
    @patch("sys.stdout", new_callable=StringIO)
    def test_missing_args(self, mock_stdout):
        """Missing args should output {} and exit 0."""
        with self.assertRaises(SystemExit) as ctx:
            main()
        self.assertEqual(ctx.exception.code, 0)
        output = mock_stdout.getvalue().strip()
        self.assertEqual(output, "{}")

    @patch("sys.argv", ["hook_runner", "unknown_event", '{"data": "test"}'])
    @patch("sys.stdout", new_callable=StringIO)
    def test_unknown_event(self, mock_stdout):
        """Unknown event should output {} and exit 0."""
        with self.assertRaises(SystemExit) as ctx:
            main()
        self.assertEqual(ctx.exception.code, 0)
        output = mock_stdout.getvalue().strip()
        self.assertEqual(output, "{}")

    @patch("sys.argv", ["hook_runner", "prompt", "invalid json"])
    @patch("sys.stdout", new_callable=StringIO)
    def test_invalid_json(self, mock_stdout):
        """Invalid JSON should output {} and exit 0."""
        with self.assertRaises(SystemExit) as ctx:
            main()
        self.assertEqual(ctx.exception.code, 0)
        output = mock_stdout.getvalue().strip()
        self.assertEqual(output, "{}")

    @patch("privacy_router.hook_runner.handle_pre_bash", return_value={})
    @patch("sys.argv", ["hook_runner", "pre_bash", '{"tool_input": {"command": "ls"}}'])
    @patch("sys.stdout", new_callable=StringIO)
    def test_pre_bash_event(self, mock_stdout, mock_handler):
        """pre_bash event should call handle_pre_bash."""
        with self.assertRaises(SystemExit) as ctx:
            main()
        self.assertEqual(ctx.exception.code, 0)
        mock_handler.assert_called_once()

    @patch("privacy_router.hook_runner.handle_tool_output", return_value={})
    @patch("sys.argv", ["hook_runner", "tool_output", '{"tool_name": "cat", "tool_response": "data"}'])
    @patch("sys.stdout", new_callable=StringIO)
    def test_tool_output_event(self, mock_stdout, mock_handler):
        """tool_output event should call handle_tool_output."""
        with self.assertRaises(SystemExit) as ctx:
            main()
        self.assertEqual(ctx.exception.code, 0)
        mock_handler.assert_called_once()

    @patch("privacy_router.hook_runner.handle_prompt", side_effect=Exception("crash"))
    @patch("sys.argv", ["hook_runner", "prompt", '{"prompt": "test"}'])
    @patch("sys.stdout", new_callable=StringIO)
    def test_handler_exception_blocks(self, mock_stdout, mock_handler):
        """Handler exceptions should produce a block response, not crash."""
        with self.assertRaises(SystemExit) as ctx:
            main()
        self.assertEqual(ctx.exception.code, 0)
        output = mock_stdout.getvalue().strip()
        result = json.loads(output)
        self.assertFalse(result.get("continue", True))
        self.assertIn("Internal error", result["stopReason"])

    @patch("privacy_router.hook_runner.handle_pre_bash", side_effect=Exception("crash"))
    @patch("sys.argv", ["hook_runner", "pre_bash", '{"tool_input": {"command": "cat .env"}}'])
    @patch("sys.stdout", new_callable=StringIO)
    def test_pre_bash_handler_exception_uses_codex_contract(self, mock_stdout, mock_handler):
        """PreToolUse exceptions should use Codex's decision/reason contract."""
        with self.assertRaises(SystemExit) as ctx:
            main()
        self.assertEqual(ctx.exception.code, 0)
        output = mock_stdout.getvalue().strip()
        result = json.loads(output)
        self.assertEqual(result["decision"], "block")
        self.assertIn("Internal error", result["reason"])


if __name__ == "__main__":
    unittest.main()
