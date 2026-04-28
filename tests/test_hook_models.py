import json
import unittest

from privacy_router.hook_models import (
    AuditEntry,
    FilterScanResponse,
    HandoffRequest,
    HookAction,
    LocalAgentConfig,
    MinimalSafeResult,
    PolicyDecisionBase,
    PolicyDecisionResponse,
    PostToolUseResponse,
    PromptHookResponse,
    RiskLevel,
)


class HookModelTests(unittest.TestCase):
    def test_policy_decision_serializes_enum_as_value(self):
        model = PolicyDecisionResponse(
            action=HookAction.REDACT,
            matched_policy="verification_output",
            reason="Verification output stays useful after automatic redaction.",
        )

        self.assertEqual(
            model.model_dump(mode="json"),
            {
                "action": "redact",
                "matched_policy": "verification_output",
                "reason": "Verification output stays useful after automatic redaction.",
                "risk_level": "none",
                "recommended_next_action": "",
                "user_choices": None,
                "redacted_output": None,
                "handoff_result": None,
                "degraded": False,
            },
        )

    def test_prompt_hook_response_matches_expected_block_shape(self):
        model = PromptHookResponse.block(
            "[PII GUARD] Prompt was automatically handed to the local OpenClaw agent."
        )

        self.assertEqual(
            model.model_dump(mode="json", by_alias=True),
            {
                "decision": "block",
                "reason": "[PII GUARD] Prompt was automatically handed to the local OpenClaw agent.",
            },
        )

    def test_post_tool_use_response_shapes_additional_context(self):
        model = PostToolUseResponse.stop_with_context(
            stop_reason="Using privacy-filtered Bash output.",
            additional_context="Contact [PRIVATE_EMAIL]",
        )

        self.assertEqual(
            model.model_dump(mode="json", by_alias=True),
            {
                "continue": False,
                "stopReason": "Using privacy-filtered Bash output.",
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": "Contact [PRIVATE_EMAIL]",
                },
            },
        )

    def test_audit_entry_is_json_serializable(self):
        entry = AuditEntry(
            timestamp=123.456,
            source="bash",
            action=HookAction.HANDOFF,
            matched_policy="secret_search",
            reason="Secret-oriented extraction should stay on the local private path.",
            command="rg -n secret /tmp/project",
            metadata={"handoff": True},
        )

        encoded = json.dumps(entry.model_dump(mode="json"))
        self.assertIn('"action": "handoff"', encoded)

    def test_filter_scan_response_defaults_changed_from_text_delta(self):
        model = FilterScanResponse(
            original="john@example.com",
            redacted="[PRIVATE_EMAIL]",
            spans=[],
            safe_path_ranges=[],
            url_replacements=[],
        )

        self.assertTrue(model.changed)

    # --- New tests for FR6 models ---

    def test_hook_action_block_value(self):
        self.assertEqual(HookAction.BLOCK.value, "block")
        self.assertIn(HookAction.BLOCK, HookAction)

    def test_risk_level_enum_values(self):
        self.assertEqual(RiskLevel.NONE.value, "none")
        self.assertEqual(RiskLevel.LOW.value, "low")
        self.assertEqual(RiskLevel.MEDIUM.value, "medium")
        self.assertEqual(RiskLevel.HIGH.value, "high")

    def test_policy_decision_defaults(self):
        model = PolicyDecisionBase(
            action=HookAction.ALLOW,
            matched_policy="default",
            reason="No PII detected.",
        )
        self.assertEqual(model.risk_level, RiskLevel.NONE)
        self.assertEqual(model.recommended_next_action, "")
        self.assertIsNone(model.user_choices)
        self.assertIsNone(model.redacted_output)
        self.assertIsNone(model.handoff_result)
        self.assertFalse(model.degraded)

    def test_policy_decision_all_fr6_fields(self):
        model = PolicyDecisionResponse(
            action=HookAction.HANDOFF,
            matched_policy="secret_extraction",
            reason="Sensitive content detected.",
            risk_level=RiskLevel.HIGH,
            recommended_next_action="Review filtered output.",
            user_choices=["accept_redacted", "reject"],
            redacted_output="The key is [REDACTED].",
            handoff_result=MinimalSafeResult(
                summary="Filtered summary",
                actionable="Use the safe version",
                withheld="3 secrets removed",
            ),
            degraded=False,
        )
        self.assertEqual(model.risk_level, RiskLevel.HIGH)
        self.assertEqual(model.recommended_next_action, "Review filtered output.")
        self.assertEqual(model.user_choices, ["accept_redacted", "reject"])
        self.assertEqual(model.redacted_output, "The key is [REDACTED].")
        self.assertIsNotNone(model.handoff_result)
        self.assertEqual(model.handoff_result.summary, "Filtered summary")
        self.assertEqual(model.handoff_result.actionable, "Use the safe version")
        self.assertEqual(model.handoff_result.withheld, "3 secrets removed")

    def test_minimal_safe_result_all_fields(self):
        result = MinimalSafeResult(
            summary="Safe output",
            actionable="Run next step",
            withheld="2 items removed",
        )
        self.assertEqual(result.summary, "Safe output")
        self.assertEqual(result.actionable, "Run next step")
        self.assertEqual(result.withheld, "2 items removed")

    def test_minimal_safe_result_optional_none(self):
        result = MinimalSafeResult(summary="Summary only")
        self.assertIsNone(result.actionable)
        self.assertIsNone(result.withheld)

    def test_local_agent_config_defaults(self):
        config = LocalAgentConfig(command=["openclaw", "run"])
        self.assertEqual(config.command, ["openclaw", "run"])
        self.assertEqual(config.message_flag, "--message")
        self.assertTrue(config.use_json)
        self.assertEqual(config.timeout, 45)

    def test_local_agent_config_custom(self):
        config = LocalAgentConfig(
            command=["my-agent", "--verbose"],
            message_flag="--input",
            use_json=False,
            timeout=120,
        )
        self.assertEqual(config.command, ["my-agent", "--verbose"])
        self.assertEqual(config.message_flag, "--input")
        self.assertFalse(config.use_json)
        self.assertEqual(config.timeout, 120)

    def test_handoff_request_serialization(self):
        req = HandoffRequest(
            source="bash_output",
            command="cat /etc/passwd",
            content="root:x:0:0:root:/root:/bin/bash",
            reason="Contains system credentials.",
        )
        data = req.model_dump(mode="json")
        self.assertEqual(data["source"], "bash_output")
        self.assertEqual(data["command"], "cat /etc/passwd")
        self.assertEqual(data["content"], "root:x:0:0:root:/root:/bin/bash")
        self.assertEqual(data["reason"], "Contains system credentials.")

    def test_degraded_invariant_block(self):
        model = PolicyDecisionResponse(
            action=HookAction.BLOCK,
            matched_policy="fallback_degraded",
            reason="Local agent unavailable, blocking.",
            degraded=True,
        )
        self.assertTrue(model.degraded)
        self.assertEqual(model.action, HookAction.BLOCK)

    def test_policy_decision_response_inherits_fr6_fields(self):
        model = PolicyDecisionResponse(
            action=HookAction.REDACT,
            matched_policy="pii",
            reason="PII found.",
            risk_level=RiskLevel.MEDIUM,
        )
        self.assertEqual(model.risk_level, RiskLevel.MEDIUM)
        self.assertFalse(model.degraded)


if __name__ == "__main__":
    unittest.main()
