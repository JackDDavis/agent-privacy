"""Cross-agent prompt-hook tests: filter_text() returning None must NOT silently
pass prompts through.  Each hook must fail closed by emitting a block/handled
response when the NLP filter is unavailable.

Also verifies that degraded decisions are audited as action=block (not allow).
"""
import json
import unittest
from io import StringIO
from unittest.mock import patch, MagicMock

import sys
from pathlib import Path

# Ensure pii_guard is importable
_PII_GUARD_ROOT = str(
    Path(__file__).resolve().parent.parent / "agent-tools" / "pii-guard"
)
if _PII_GUARD_ROOT not in sys.path:
    sys.path.insert(0, _PII_GUARD_ROOT)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _run_hook_main(hook_module_path: str, prompt: str) -> tuple[int, str, list]:
    """Import and run a prompt hook's main(), capturing stdout and audit calls.

    Returns (exit_code, stdout_text, audit_call_args_list).
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location("hook_under_test", hook_module_path)
    mod = importlib.util.module_from_spec(spec)

    # Patch stdin with prompt payload
    payload = json.dumps({"prompt": prompt})
    fake_stdin = StringIO(payload)

    audit_calls: list[dict] = []
    original_emit = None

    def _capture_audit(**kwargs):
        audit_calls.append(kwargs)

    with (
        patch.object(sys, "stdin", fake_stdin),
        patch("pii_guard.client.filter_text", return_value=None),
        patch("pii_guard.hook_runtime.emit_audit", side_effect=_capture_audit),
        patch("pii_guard.hook_runtime.begin_turn", return_value="test-decision-id"),
        patch("pii_guard.pending.load_pending_prompt", return_value=None),
    ):
        captured = StringIO()
        with patch.object(sys, "stdout", captured):
            spec.loader.exec_module(mod)
            rc = mod.main()

    return rc, captured.getvalue().strip(), audit_calls


# ---------------------------------------------------------------------------
# Codex prompt hook
# ---------------------------------------------------------------------------

class TestCodexDegradedBlocks(unittest.TestCase):
    """Codex prompt hook must block when filter_text() is None."""

    HOOK = str(
        Path(__file__).resolve().parent.parent / ".codex" / "hooks" / "pii_prompt_hook.py"
    )

    def test_filter_none_does_not_silently_allow(self):
        rc, stdout, audits = _run_hook_main(self.HOOK, "Call me at 555-867-5309")
        # Must emit a response (not empty)
        self.assertTrue(stdout, "Codex hook produced no output on degraded — prompt passed through")
        resp = json.loads(stdout)
        # Codex block response shape
        self.assertEqual(resp.get("decision"), "block")

    def test_filter_none_audit_action_is_block(self):
        _, _, audits = _run_hook_main(self.HOOK, "My email is test@example.com")
        degraded_audits = [a for a in audits if a.get("matched_policy") == "degraded"]
        self.assertTrue(degraded_audits, "No degraded audit entry emitted")
        self.assertEqual(degraded_audits[0]["action"], "block")


# ---------------------------------------------------------------------------
# Claude prompt hook
# ---------------------------------------------------------------------------

class TestClaudeDegradedBlocks(unittest.TestCase):
    """Claude prompt hook must block when filter_text() is None."""

    HOOK = str(
        Path(__file__).resolve().parent.parent / ".claude" / "hooks" / "pii_prompt_hook.py"
    )

    def test_filter_none_does_not_silently_allow(self):
        rc, stdout, audits = _run_hook_main(self.HOOK, "Call me at 555-867-5309")
        self.assertTrue(stdout, "Claude hook produced no output on degraded — prompt passed through")
        resp = json.loads(stdout)
        self.assertEqual(resp.get("decision"), "block")

    def test_filter_none_audit_action_is_block(self):
        _, _, audits = _run_hook_main(self.HOOK, "My email is test@example.com")
        degraded_audits = [a for a in audits if a.get("matched_policy") == "degraded"]
        self.assertTrue(degraded_audits, "No degraded audit entry emitted")
        self.assertEqual(degraded_audits[0]["action"], "block")


# ---------------------------------------------------------------------------
# Copilot prompt hook
# ---------------------------------------------------------------------------

class TestCopilotDegradedBlocks(unittest.TestCase):
    """Copilot prompt hook must block when filter_text() is None."""

    HOOK = str(
        Path(__file__).resolve().parent.parent / ".copilot" / "hooks" / "pii_prompt_hook.py"
    )

    def test_filter_none_does_not_silently_allow(self):
        rc, stdout, audits = _run_hook_main(self.HOOK, "Call me at 555-867-5309")
        self.assertTrue(stdout, "Copilot hook produced no output on degraded — prompt passed through")
        resp = json.loads(stdout)
        # Copilot block shape
        self.assertTrue(resp.get("handled"), "Copilot response missing 'handled: true'")

    def test_filter_none_audit_action_is_block(self):
        _, _, audits = _run_hook_main(self.HOOK, "My email is test@example.com")
        degraded_audits = [a for a in audits if a.get("matched_policy") == "degraded"]
        self.assertTrue(degraded_audits, "No degraded audit entry emitted")
        self.assertEqual(degraded_audits[0]["action"], "block")


if __name__ == "__main__":
    unittest.main()
