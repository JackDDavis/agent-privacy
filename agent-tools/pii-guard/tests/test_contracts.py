"""Unit tests for pii_guard.contracts — agent response builders and handoff routing."""
import pytest
from pii_guard.classifier import RiskLevel
from pii_guard.contracts import (
    build_codex_response, build_claude_response, build_copilot_response,
    build_warn_response, build_block_response,
    route_handoff, HandoffOutcome,
)


class TestHandoffRouting:
    @pytest.mark.unit
    def test_high_risk_routes_to_openclaw(self):
        assert route_handoff(RiskLevel.High) == HandoffOutcome.handoff_to_openclaw

    @pytest.mark.unit
    def test_medium_risk_routes_to_model_transform(self):
        assert route_handoff(RiskLevel.Medium) == HandoffOutcome.model_transform

    @pytest.mark.unit
    def test_low_risk_routes_to_model_transform(self):
        assert route_handoff(RiskLevel.Low) == HandoffOutcome.model_transform


class TestCodexResponse:
    @pytest.mark.unit
    def test_none_returns_none(self):
        assert build_codex_response(RiskLevel.None_) is None

    @pytest.mark.unit
    def test_high_prompt_blocks(self):
        resp = build_codex_response(RiskLevel.High, hook_type="prompt")
        assert resp["decision"] == "block"
        assert "secret" in resp["reason"].lower() or "account" in resp["reason"].lower()

    @pytest.mark.unit
    def test_high_prompt_no_raw_content(self):
        resp = build_codex_response(RiskLevel.High, hook_type="prompt")
        assert "output" not in resp
        assert "redacted" not in resp

    @pytest.mark.unit
    def test_low_prompt_uses_additional_context(self):
        data = {"spans": [{"entity_group": "private_person", "score": 0.9, "word": "Alice"}]}
        resp = build_codex_response(RiskLevel.Low, data=data, hook_type="prompt")
        assert "hookSpecificOutput" in resp
        assert "additionalContext" in resp["hookSpecificOutput"]

    @pytest.mark.unit
    def test_high_tool_blocks(self):
        resp = build_codex_response(RiskLevel.High, hook_type="tool")
        assert resp["decision"] == "block"

    @pytest.mark.unit
    def test_medium_prompt_blocks(self):
        resp = build_codex_response(RiskLevel.Medium, hook_type="prompt")
        assert resp["decision"] == "block"
        assert "Route to OpenClaw" in resp["reason"]

    @pytest.mark.unit
    def test_medium_prompt_with_redaction_offers_handoff(self):
        data = {
            "redacted": "check junk mail for [PRIVATE_EMAIL]",
            "spans": [{"entity_group": "private_email", "score": 0.9, "word": "a@b.com"}],
        }
        resp = build_codex_response(
            RiskLevel.Medium,
            data=data,
            text="check junk mail for a@b.com",
            hook_type="prompt",
        )
        assert resp["decision"] == "block"
        assert "Send redacted" in resp["reason"]
        assert "Route to OpenClaw" in resp["reason"]
        assert "Edit" in resp["reason"]


class TestClaudeResponse:
    @pytest.mark.unit
    def test_none_returns_none(self):
        assert build_claude_response(RiskLevel.None_) is None

    @pytest.mark.unit
    def test_high_prompt_blocks(self):
        resp = build_claude_response(RiskLevel.High, hook_type="prompt")
        assert resp["decision"] == "block"

    @pytest.mark.unit
    def test_low_prompt_uses_additional_context(self):
        data = {"spans": [{"entity_group": "private_person", "score": 0.9, "word": "Bob"}]}
        resp = build_claude_response(RiskLevel.Low, data=data, hook_type="prompt")
        # Non-blocking: hookSpecificOutput with additionalContext (no "decision":"block")
        assert "decision" not in resp
        assert resp["hookSpecificOutput"]["hookEventName"] == "UserPromptSubmit"
        assert "Bob" in resp["hookSpecificOutput"]["additionalContext"]
        assert "1:" in resp["hookSpecificOutput"]["additionalContext"]

    @pytest.mark.unit
    def test_high_tool_blocks(self):
        resp = build_claude_response(RiskLevel.High, hook_type="tool")
        assert resp["continue"] is False

    @pytest.mark.unit
    def test_medium_prompt_offers_handoff(self):
        resp = build_claude_response(RiskLevel.Medium, hook_type="prompt")
        assert resp["decision"] == "block"
        assert "Route to OpenClaw" in resp["reason"]


class TestCopilotResponse:
    @pytest.mark.unit
    def test_none_returns_none(self):
        assert build_copilot_response(RiskLevel.None_) is None

    @pytest.mark.unit
    def test_high_prompt_handled(self):
        resp = build_copilot_response(RiskLevel.High, hook_type="prompt")
        assert resp["handled"] is True
        assert resp["handledBy"] == "pii-guard"

    @pytest.mark.unit
    def test_low_prompt_passes_through(self):
        # Non-blocking: Copilot has no inline-guidance channel, so Low → None
        # which lets the prompt through. Audit log still records risk_level=Low.
        data = {"spans": [{"entity_group": "private_person", "score": 0.9, "word": "Eve"}]}
        resp = build_copilot_response(RiskLevel.Low, data=data, hook_type="prompt")
        assert resp is None

    @pytest.mark.unit
    def test_high_tool_blocks(self):
        resp = build_copilot_response(RiskLevel.High, hook_type="tool")
        assert resp["continue"] is False

    @pytest.mark.unit
    def test_medium_prompt_offers_handoff(self):
        resp = build_copilot_response(RiskLevel.Medium, hook_type="prompt")
        assert resp["handled"] is True
        assert "Route to OpenClaw" in resp["responseContent"]


class TestFailClosedResponses:
    @pytest.mark.unit
    def test_warn_response_no_content(self):
        """Filter unavailable + no high patterns → warn with no content."""
        resp = build_warn_response("codex")
        assert resp["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
        assert "additionalContext" in resp["hookSpecificOutput"]
        assert "decision" not in resp
        # No raw content fields
        assert "output" not in resp
        assert "redacted" not in resp
        assert "responseContent" not in resp

    @pytest.mark.unit
    def test_block_response_no_content(self):
        """Filter unavailable + deterministic High → block with no content."""
        resp = build_block_response("codex")
        assert resp["decision"] == "block"
        assert "output" not in resp
        assert "redacted" not in resp

    @pytest.mark.unit
    def test_warn_response_copilot_prompt(self):
        resp = build_warn_response("copilot", hook_type="prompt")
        assert resp["handled"] is True
        assert "responseContent" in resp

    @pytest.mark.unit
    def test_block_response_copilot_prompt(self):
        resp = build_block_response("copilot", hook_type="prompt")
        assert resp["handled"] is True

    @pytest.mark.unit
    def test_warn_response_claude_prompt(self):
        resp = build_warn_response("claude", hook_type="prompt")
        assert resp["decision"] == "block"

    @pytest.mark.unit
    def test_block_response_tool_no_raw_content(self):
        """Ensure block response for tool hooks contains no raw content fields."""
        for agent in ("codex", "claude", "copilot"):
            resp = build_block_response(agent, hook_type="tool")
            assert "output" not in resp
            assert "redacted" not in resp
