"""Integration coverage for privacy-router handoff selection.

These tests keep external backends stubbed, but exercise the real prompt/tool
pipelines plus the real handoff router so route selection cannot drift silently.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from privacy_router.hook_models import DirectInferenceConfig, RiskLevel, SpanLike
from privacy_router.hook_policy import FilterScanResult
from privacy_router.hook_runner import handle_prompt, handle_tool_output


def _scan(*, original: str, redacted: str, entity_group: str, word: str) -> FilterScanResult:
    return FilterScanResult(
        original=original,
        redacted=redacted,
        spans=[
            SpanLike(
                entity_group=entity_group,
                score=1.0,
                word=word,
                start=original.index(word),
                end=original.index(word) + len(word),
            )
        ],
        changed=True,
        safe_path_ranges=[],
        url_replacements=[],
    )


def _low_risk_email_scan() -> FilterScanResult:
    return _scan(
        original="Email john@example.com",
        redacted="Email [PRIVATE_EMAIL]",
        entity_group="private_email",
        word="john@example.com",
    )


def _high_risk_secret_scan() -> FilterScanResult:
    return _scan(
        original="The secret is abc123",
        redacted="The [SECRET]",
        entity_group="secret",
        word="abc123",
    )


def _high_risk_account_scan() -> FilterScanResult:
    return _scan(
        original="account_number=12345",
        redacted="[ACCOUNT_NUMBER]",
        entity_group="account_number",
        word="12345",
    )


class HandoffPipelineIntegrationTests(unittest.TestCase):
    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.handoff_router.route_to_local_agent")
    @patch("privacy_router.handoff_router.route_to_direct_inference", return_value="Summary: Done by Ollama.")
    @patch(
        "privacy_router.handoff_router.load_direct_inference_config",
        return_value=DirectInferenceConfig(base_url="http://ollama.test:11434", model="qwen3:32b"),
    )
    @patch("privacy_router.hook_runner.scan_text", return_value=_low_risk_email_scan())
    def test_prompt_handoff_low_risk_routes_to_ollama(
        self, _scan_text, _config, direct, openclaw, audit
    ):
        result = handle_prompt({"prompt": "[handoff] Email john@example.com"})

        self.assertFalse(result.get("continue", True))
        self.assertIn("[LOCAL AGENT RESULT]", result["stopReason"])
        self.assertIn("Done by Ollama", result["stopReason"])
        direct.assert_called_once()
        openclaw.assert_not_called()

        request = direct.call_args.args[1]
        self.assertEqual(request.source, "prompt")
        self.assertEqual(request.command, "")
        self.assertEqual(request.content, "Email john@example.com")
        audit.assert_any_call(
            "prompt",
            unittest.mock.ANY,
            metadata={"handoff_route": "direct"},
        )

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.handoff_router.route_to_local_agent")
    @patch("privacy_router.handoff_router.route_to_direct_inference", return_value="Summary: Secret withheld.")
    @patch(
        "privacy_router.handoff_router.load_direct_inference_config",
        return_value=DirectInferenceConfig(base_url="http://ollama.test:11434", model="qwen3:32b"),
    )
    @patch("privacy_router.hook_runner.scan_text", return_value=_high_risk_secret_scan())
    def test_redact_high_risk_prompt_upgrades_to_ollama_handoff(
        self, _scan_text, _config, direct, openclaw, audit
    ):
        result = handle_prompt({"prompt": "[redact] The secret is abc123"})

        self.assertFalse(result.get("continue", True))
        self.assertIn("[LOCAL AGENT RESULT]", result["stopReason"])
        direct.assert_called_once()
        openclaw.assert_not_called()

        decision = next(
            call.args[1]
            for call in audit.call_args_list
            if call.kwargs.get("metadata") == {"handoff_route": "direct"}
        )
        self.assertEqual(decision.matched_policy, "prompt_redact_upgraded_to_handoff")
        self.assertEqual(decision.risk_level, RiskLevel.HIGH)
        audit.assert_any_call(
            "prompt",
            unittest.mock.ANY,
            metadata={"handoff_route": "direct"},
        )

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.handoff_router.route_to_local_agent")
    @patch("privacy_router.handoff_router.route_to_direct_inference", return_value="Summary: Minimal private summary.")
    @patch(
        "privacy_router.handoff_router.load_direct_inference_config",
        return_value=DirectInferenceConfig(base_url="http://ollama.test:11434", model="qwen3:32b"),
    )
    @patch("privacy_router.hook_runner.scan_text", return_value=_high_risk_secret_scan())
    def test_prompt_handoff_high_risk_routes_to_ollama_for_minimal_summary(
        self, _scan_text, _config, direct, openclaw, audit
    ):
        result = handle_prompt({"prompt": "[handoff] The secret is abc123"})

        self.assertFalse(result.get("continue", True))
        self.assertIn("[LOCAL AGENT RESULT]", result["stopReason"])
        self.assertIn("Minimal private summary", result["stopReason"])
        direct.assert_called_once()
        openclaw.assert_not_called()

        request = direct.call_args.args[1]
        self.assertEqual(request.source, "prompt")
        self.assertEqual(request.content, "The secret is abc123")
        audit.assert_any_call(
            "prompt",
            unittest.mock.ANY,
            metadata={"handoff_route": "direct"},
        )

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.handoff_router.route_to_local_agent")
    @patch("privacy_router.handoff_router.route_to_direct_inference", return_value="Summary: Account detail summarized locally.")
    @patch(
        "privacy_router.handoff_router.load_direct_inference_config",
        return_value=DirectInferenceConfig(base_url="http://ollama.test:11434", model="qwen3:32b"),
    )
    @patch("privacy_router.hook_runner.scan_text", return_value=_high_risk_account_scan())
    def test_tool_output_high_risk_file_content_routes_to_ollama_summary(
        self, _scan_text, _config, direct, openclaw, audit
    ):
        result = handle_tool_output(
            {
                "tool_name": "cat private-ledger.txt",
                "tool_input": {"command": "cat private-ledger.txt"},
                "tool_response": "account_number=12345",
            }
        )

        self.assertFalse(result.get("continue", True))
        self.assertEqual(result["stopReason"], "Content was routed to the local private agent.")
        self.assertIn("Account detail summarized locally", result["hookSpecificOutput"]["additionalContext"])
        direct.assert_called_once()
        openclaw.assert_not_called()

        request = direct.call_args.args[1]
        self.assertEqual(request.source, "file_content")
        self.assertEqual(request.command, "cat private-ledger.txt")
        self.assertEqual(request.content, "account_number=12345")
        audit.assert_any_call(
            "tool_output",
            unittest.mock.ANY,
            command="cat private-ledger.txt",
            metadata={"handoff_route": "direct"},
        )


if __name__ == "__main__":
    unittest.main()
