import json
import tempfile
from pathlib import Path

_HOME = str(Path.home())
import subprocess
import unittest
from unittest.mock import MagicMock, patch, mock_open

from privacy_router.hook_models import (
    HandoffRequest,
    HookAction,
    LocalAgentConfig,
    MinimalSafeResult,
    RiskLevel,
    SpanLike,
)
from privacy_router import hook_policy
from privacy_router.hook_policy import (
    REPO_ROOT,
    OPENCLAW_DEFAULT,
    FilterScanResult,
    classify_bash_filter_failure,
    classify_bash_policy,
    classify_prompt_filter_failure,
    classify_prompt_policy,
    load_local_agent_config,
    route_to_local_agent,
    scan_text,
    shape_return_payload,
)


class HookPolicyTests(unittest.TestCase):
    def make_scan(
        self,
        *,
        original="sample output",
        redacted="sample output",
        spans=None,
        changed=False,
    ):
        return FilterScanResult(
            original=original,
            redacted=redacted,
            spans=spans or [],
            changed=changed,
            safe_path_ranges=[],
            url_replacements=[],
        )

    def test_load_filter_host_prefers_environment(self):
        with patch.dict("os.environ", {"PRIVACY_FILTER_HOST": "http://filter.example:8005/"}):
            self.assertEqual(hook_policy._load_filter_host(), "http://filter.example:8005")

    def test_load_filter_host_uses_local_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(json.dumps({"filter_host": "http://filter.example:8005/"}), encoding="utf-8")
            with patch.dict("os.environ", {}, clear=True), patch.object(hook_policy, "FILTER_CONFIG_PATH", config_path):
                self.assertEqual(hook_policy._load_filter_host(), "http://filter.example:8005")

    def test_load_filter_host_defaults_to_remote_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing_path = Path(tmp) / "missing.json"
            with patch.dict("os.environ", {}, clear=True), patch.object(hook_policy, "FILTER_CONFIG_PATH", missing_path):
                self.assertEqual(hook_policy._load_filter_host(), hook_policy.DEFAULT_FILTER_HOST)

    # ------------------------------------------------------------------
    # classify_prompt_policy
    # ------------------------------------------------------------------

    def test_prompt_clean_is_allowed(self):
        decision = classify_prompt_policy(
            "Summarize the implementation plan.",
            self.make_scan(),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)
        self.assertEqual(decision.risk_level, RiskLevel.NONE)
        self.assertEqual(decision.matched_policy, "prompt_clean")

    def test_prompt_low_risk_email_is_redacted(self):
        decision = classify_prompt_policy(
            "Email john@example.com the report.",
            self.make_scan(
                original="Email john@example.com the report.",
                redacted="Email [PRIVATE_EMAIL] the report.",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=1.0,
                        word="john@example.com",
                        start=6,
                        end=22,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.risk_level, RiskLevel.LOW)
        self.assertEqual(decision.user_choices, ["allow", "redact", "handoff"])
        self.assertEqual(decision.redacted_output, "Email [PRIVATE_EMAIL] the report.")

    def test_prompt_date_only_content_is_allowed(self):
        decision = classify_prompt_policy(
            "Document created on 2026-04-27.",
            self.make_scan(
                original="Document created on 2026-04-27.",
                redacted="Document created on [PRIVATE_DATE].",
                spans=[
                    SpanLike(
                        entity_group="private_date",
                        score=1.0,
                        word="2026-04-27",
                        start=20,
                        end=30,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)
        self.assertEqual(decision.risk_level, RiskLevel.NONE)
        self.assertEqual(decision.matched_policy, "prompt_clean")

    def test_prompt_high_risk_secret_is_handoff(self):
        decision = classify_prompt_policy(
            "The secret is abc123.",
            self.make_scan(
                original="The secret is abc123.",
                redacted="The [SECRET].",
                spans=[
                    SpanLike(
                        entity_group="secret",
                        score=1.0,
                        word="abc123",
                        start=14,
                        end=20,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.HANDOFF)
        self.assertEqual(decision.risk_level, RiskLevel.HIGH)
        self.assertEqual(decision.user_choices, ["handoff"])
        self.assertIsNone(decision.redacted_output)

    # ------------------------------------------------------------------
    # classify_prompt_filter_failure
    # ------------------------------------------------------------------

    def test_prompt_filter_failure_blocks(self):
        decision = classify_prompt_filter_failure("anything")
        self.assertEqual(decision.action, HookAction.BLOCK)
        self.assertTrue(decision.degraded)
        self.assertEqual(decision.risk_level, RiskLevel.HIGH)
        self.assertEqual(decision.matched_policy, "prompt_filter_unavailable")

    # ------------------------------------------------------------------
    # classify_bash_policy
    # ------------------------------------------------------------------

    def test_verification_output_prefers_redaction(self):
        decision = classify_bash_policy(
            command="python -m unittest discover -s tests -v",
            content="Contact john@example.com",
            scan=self.make_scan(
                original="Contact john@example.com",
                redacted="Contact [PRIVATE_EMAIL]",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=1.0,
                        word="john@example.com",
                        start=8,
                        end=24,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.matched_policy, "verification_output")
        self.assertEqual(decision.risk_level, RiskLevel.LOW)
        self.assertEqual(decision.redacted_output, "Contact [PRIVATE_EMAIL]")

    def test_secret_search_output_is_handed_off(self):
        decision = classify_bash_policy(
            command=f"rg -n secret {_HOME}/project",
            content="SECRET_KEY=abc123",
            scan=self.make_scan(
                original="SECRET_KEY=abc123",
                redacted="[SECRET]",
                spans=[
                    SpanLike(
                        entity_group="secret",
                        score=1.0,
                        word="abc123",
                        start=11,
                        end=17,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.HANDOFF)
        self.assertEqual(decision.matched_policy, "secret_search")
        self.assertEqual(decision.risk_level, RiskLevel.HIGH)
        self.assertEqual(decision.user_choices, ["handoff"])

    def test_trusted_bounded_source_read_is_allowed(self):
        decision = classify_bash_policy(
            command=f"sed -n '1,40p' {str(REPO_ROOT)}/docs/example.md",
            content="Contact john@example.com",
            scan=self.make_scan(
                original="Contact john@example.com",
                redacted="Contact [PRIVATE_EMAIL]",
                spans=[
                    SpanLike(
                        entity_group="private_email",
                        score=1.0,
                        word="john@example.com",
                        start=8,
                        end=24,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)
        self.assertEqual(decision.matched_policy, "trusted_code_read")
        self.assertEqual(decision.risk_level, RiskLevel.NONE)
        self.assertIsNone(decision.redacted_output)

    def test_unchanged_unknown_output_is_allowed(self):
        decision = classify_bash_policy(
            command="git status --short",
            content=" M privacy_router/main.py",
            scan=self.make_scan(),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)
        self.assertEqual(decision.matched_policy, "no_sensitive_change")
        self.assertEqual(decision.risk_level, RiskLevel.NONE)

    def test_bash_date_only_output_is_allowed(self):
        decision = classify_bash_policy(
            command="stat document.docx",
            content="Birth: 2026-04-27",
            scan=self.make_scan(
                original="Birth: 2026-04-27",
                redacted="Birth: [PRIVATE_DATE]",
                spans=[
                    SpanLike(
                        entity_group="private_date",
                        score=1.0,
                        word="2026-04-27",
                        start=7,
                        end=17,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)
        self.assertEqual(decision.risk_level, RiskLevel.NONE)
        self.assertEqual(decision.matched_policy, "no_sensitive_change")

    def test_high_risk_entity_in_bash_is_handoff(self):
        decision = classify_bash_policy(
            command="echo test",
            content="account_number=12345",
            scan=self.make_scan(
                original="account_number=12345",
                redacted="[ACCOUNT_NUMBER]",
                spans=[
                    SpanLike(
                        entity_group="account_number",
                        score=1.0,
                        word="12345",
                        start=15,
                        end=20,
                    )
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.HANDOFF)
        self.assertEqual(decision.matched_policy, "high_risk_entities")
        self.assertEqual(decision.risk_level, RiskLevel.HIGH)

    # ------------------------------------------------------------------
    # classify_bash_filter_failure
    # ------------------------------------------------------------------

    def test_bash_filter_failure_default_blocks(self):
        decision = classify_bash_filter_failure("echo hello")
        self.assertEqual(decision.action, HookAction.BLOCK)
        self.assertTrue(decision.degraded)
        self.assertEqual(decision.risk_level, RiskLevel.HIGH)
        self.assertEqual(decision.matched_policy, "bash_filter_unavailable")

    # ------------------------------------------------------------------
    # scan_text
    # ------------------------------------------------------------------

    @patch("privacy_router.hook_policy.ensure_server", return_value=True)
    @patch("privacy_router.hook_policy.requests.post")
    def test_scan_text_retries_after_request_failure(self, mock_post, mock_ensure):
        first_error = hook_policy.requests.ConnectionError("connection refused")
        success_response = MagicMock()
        success_response.json.return_value = {
            "original": "Contact john@example.com",
            "redacted": "Contact [PRIVATE_EMAIL]",
            "spans": [],
            "changed": True,
            "safe_path_ranges": [],
            "url_replacements": [],
        }
        success_response.raise_for_status.return_value = None
        mock_post.side_effect = [first_error, success_response]

        result = scan_text("Contact john@example.com")

        self.assertTrue(result.changed)
        self.assertEqual(mock_post.call_count, 2)
        mock_ensure.assert_called_once()

    @patch("privacy_router.hook_policy.ensure_server", return_value=False)
    @patch("privacy_router.hook_policy.requests.post")
    def test_scan_text_raises_if_recovery_fails(self, mock_post, mock_ensure):
        mock_post.side_effect = hook_policy.requests.ConnectionError("connection refused")

        with self.assertRaises(hook_policy.requests.ConnectionError):
            scan_text("Contact john@example.com")

        mock_ensure.assert_called_once()

    def test_bash_filter_failure_openclaw_allows(self):
        decision = classify_bash_filter_failure("openclaw doctor")
        self.assertEqual(decision.action, HookAction.ALLOW)
        self.assertFalse(decision.degraded)

    def test_bash_filter_failure_verification_allows(self):
        decision = classify_bash_filter_failure("python -m pytest tests/")
        self.assertEqual(decision.action, HookAction.ALLOW)
        self.assertFalse(decision.degraded)

    def test_bash_filter_failure_trusted_bounded_read_allows(self):
        decision = classify_bash_filter_failure(
            f"cat {str(REPO_ROOT)}/README.md"
        )
        self.assertEqual(decision.action, HookAction.ALLOW)
        self.assertFalse(decision.degraded)

    # ------------------------------------------------------------------
    # route_to_local_agent
    # ------------------------------------------------------------------

    def _make_request(self):
        return HandoffRequest(
            source="bash",
            command="echo test",
            content="sensitive data",
            reason="test reason",
        )

    @patch("privacy_router.hook_policy.subprocess.run")
    def test_route_to_local_agent_success(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps({"text": "Agent reply"}),
            stderr="",
        )
        result = route_to_local_agent(OPENCLAW_DEFAULT, self._make_request())
        self.assertEqual(result, "Agent reply")
        cmd = mock_run.call_args.args[0]
        self.assertEqual(Path(cmd[0]).name, "openclaw")
        self.assertIn("--json", cmd)
        self.assertIn("--timeout", cmd)
        self.assertEqual(mock_run.call_args.kwargs["timeout"], 135)

    @patch("privacy_router.hook_policy.fcntl.flock")
    @patch("privacy_router.hook_policy.subprocess.run")
    def test_route_to_local_agent_openclaw_uses_lock(self, mock_run, mock_flock):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps({"text": "Agent reply"}),
            stderr="",
        )
        result = route_to_local_agent(OPENCLAW_DEFAULT, self._make_request())
        self.assertEqual(result, "Agent reply")
        mock_flock.assert_called()

    @patch("privacy_router.hook_policy.subprocess.run")
    def test_route_to_local_agent_nonzero_exit_raises(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=1, stdout="", stderr="command not found"
        )
        with self.assertRaises(RuntimeError):
            route_to_local_agent(OPENCLAW_DEFAULT, self._make_request())
        # No retry — called only once
        self.assertEqual(mock_run.call_count, 1)

    @patch("privacy_router.hook_policy.subprocess.run")
    def test_route_to_local_agent_empty_then_success(self, mock_run):
        mock_run.side_effect = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(
                returncode=0,
                stdout=json.dumps({"text": "Retry OK"}),
                stderr="",
            ),
        ]
        result = route_to_local_agent(OPENCLAW_DEFAULT, self._make_request())
        self.assertEqual(result, "Retry OK")
        self.assertEqual(mock_run.call_count, 2)

    @patch("privacy_router.hook_policy.subprocess.run")
    def test_route_to_local_agent_empty_twice_raises(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        with self.assertRaises(RuntimeError):
            route_to_local_agent(OPENCLAW_DEFAULT, self._make_request())
        self.assertEqual(mock_run.call_count, 2)

    @patch("privacy_router.hook_policy.subprocess.run")
    def test_route_to_local_agent_timeout_raises(self, mock_run):
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="test", timeout=45)
        with self.assertRaises(RuntimeError):
            route_to_local_agent(OPENCLAW_DEFAULT, self._make_request())

    @patch("privacy_router.hook_policy.subprocess.run")
    def test_route_to_local_agent_custom_non_openclaw_command_uses_config_timeout(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="plain output", stderr="")
        cfg = LocalAgentConfig(command=["my-agent", "run"], message_flag="-m", use_json=False, timeout=60)
        result = route_to_local_agent(cfg, self._make_request())
        self.assertEqual(result, "plain output")
        cmd = mock_run.call_args.args[0]
        self.assertEqual(cmd[:2], ["my-agent", "run"])
        self.assertNotIn("--timeout", cmd)
        self.assertEqual(mock_run.call_args.kwargs["timeout"], 60)

    @patch("privacy_router.hook_policy.fcntl.flock")
    @patch("privacy_router.hook_policy.subprocess.run")
    def test_route_to_local_agent_custom_non_openclaw_command_skips_lock(self, mock_run, mock_flock):
        mock_run.return_value = MagicMock(returncode=0, stdout="plain output", stderr="")
        cfg = LocalAgentConfig(command=["my-agent", "run"], message_flag="-m", use_json=False, timeout=60)
        result = route_to_local_agent(cfg, self._make_request())
        self.assertEqual(result, "plain output")
        mock_flock.assert_not_called()

    # ------------------------------------------------------------------
    # shape_return_payload
    # ------------------------------------------------------------------

    def test_shape_structured_response(self):
        text = "Summary: The code is clean.\nActionable: No changes needed.\nWithheld: Internal metrics omitted."
        result = shape_return_payload(text)
        self.assertEqual(result.summary, "The code is clean.")
        self.assertEqual(result.actionable, "No changes needed.")
        self.assertEqual(result.withheld, "Internal metrics omitted.")

    def test_shape_plain_text(self):
        text = "Just a plain answer with no labels."
        result = shape_return_payload(text)
        self.assertEqual(result.summary, text)
        self.assertIsNone(result.actionable)
        self.assertIsNone(result.withheld)

    def test_shape_empty_string(self):
        result = shape_return_payload("")
        self.assertEqual(result.summary, "No response from local agent.")
        self.assertIsNone(result.actionable)
        self.assertIsNone(result.withheld)

    # ------------------------------------------------------------------
    # load_local_agent_config
    # ------------------------------------------------------------------

    @patch("privacy_router.hook_policy.AGENT_CONFIG_PATH")
    def test_load_config_file_absent(self, mock_path):
        mock_path.read_text.side_effect = FileNotFoundError
        config = load_local_agent_config()
        self.assertEqual(config.timeout, 120)
        self.assertEqual(config.command, OPENCLAW_DEFAULT.command)

    @patch("privacy_router.hook_policy.AGENT_CONFIG_PATH")
    def test_load_config_valid_json(self, mock_path):
        mock_path.read_text.return_value = json.dumps(
            {
                "command": ["my-agent", "run"],
                "message_flag": "-m",
                "use_json": False,
                "timeout": 60,
            }
        )
        config = load_local_agent_config()
        self.assertEqual(config.command, ["my-agent", "run"])
        self.assertEqual(config.timeout, 60)
        self.assertFalse(config.use_json)

    @patch("privacy_router.hook_policy.AGENT_CONFIG_PATH")
    def test_load_config_malformed_json(self, mock_path):
        mock_path.read_text.return_value = "not valid json {{"
        config = load_local_agent_config()
        self.assertEqual(config.timeout, 120)

    # ------------------------------------------------------------------
    # Preserved tests
    # ------------------------------------------------------------------

    def test_extract_openclaw_text_reads_payload_text(self):
        payload = {
            "payloads": [
                {"text": "READY", "mediaUrl": None},
            ],
            "meta": {"durationMs": 12},
        }
        self.assertEqual(hook_policy._extract_openclaw_text(payload), "READY")

    def test_format_prompt_handoff_message_does_not_echo_result(self):
        with patch(
            "privacy_router.hook_policy.route_to_openclaw",
            return_value="Sensitive summary that should not be echoed",
        ):
            result = hook_policy.format_prompt_handoff_message()
        self.assertEqual(
            result,
            "[PII GUARD] Prompt was automatically handed to the local OpenClaw agent.",
        )


if __name__ == "__main__":
    unittest.main()
