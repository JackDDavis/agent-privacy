"""Unit tests for privacy_router.handoff_router.py — all backends stubbed, no live services."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from privacy_router.hook_models import (
    DirectInferenceConfig,
    HandoffRequest,
    HandoffRoute,
    RiskLevel,
)
from privacy_router.handoff_router import (
    classify_handoff_task,
    load_direct_inference_config,
    route_handoff,
    route_to_direct_inference,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _req(source="file_content", command="cat notes.txt", content="Jane Doe email@test.com"):
    return HandoffRequest(source=source, command=command, content=content, reason="test")


def _decision(matched_policy="bounded_source_inspection", risk_level=RiskLevel.MEDIUM):
    from privacy_router.hook_models import HookAction, PolicyDecisionResponse
    return PolicyDecisionResponse(
        action=HookAction.HANDOFF,
        matched_policy=matched_policy,
        reason="test reason",
        risk_level=risk_level,
    )


# ---------------------------------------------------------------------------
# T005 — Routing table: DIRECT cases
# ---------------------------------------------------------------------------

class TestClassifyHandoffTaskDirect(unittest.TestCase):

    def test_file_content_bounded_source_inspection_medium(self):
        # After the bounded read policy fix, MEDIUM risk bounded reads no longer
        # occur (LOW-risk redacts inline, HIGH-risk hands off). But if they did,
        # they'd route to OpenClaw for safety.
        route = classify_handoff_task(
            "file_content", "cat notes.txt", "bounded_source_inspection", RiskLevel.MEDIUM
        )
        self.assertEqual(route, HandoffRoute.OPENCLAW)

    def test_prompt_sensitive_content_low(self):
        route = classify_handoff_task(
            "prompt", "", "prompt_sensitive_content", RiskLevel.LOW
        )
        self.assertEqual(route, HandoffRoute.DIRECT)

    def test_prompt_sensitive_content_medium(self):
        route = classify_handoff_task(
            "prompt", "", "prompt_sensitive_content", RiskLevel.MEDIUM
        )
        self.assertEqual(route, HandoffRoute.DIRECT)

    def test_prompt_redact_upgraded_to_handoff_any_risk(self):
        for risk in (RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH):
            with self.subTest(risk=risk):
                route = classify_handoff_task(
                    "prompt", "", "prompt_redact_upgraded_to_handoff", risk
                )
                self.assertEqual(route, HandoffRoute.DIRECT)


# ---------------------------------------------------------------------------
# T014 — Routing table: OPENCLAW cases
# ---------------------------------------------------------------------------

class TestClassifyHandoffTaskOpenClaw(unittest.TestCase):

    def test_bash_command_any_policy_any_risk(self):
        for risk in (RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH):
            with self.subTest(risk=risk):
                route = classify_handoff_task(
                    "bash_command", "cat ~/.ssh/config", "bounded_source_inspection", risk
                )
                self.assertEqual(route, HandoffRoute.OPENCLAW)

    def test_file_content_secret_search_high(self):
        route = classify_handoff_task(
            "file_content", "rg secrets .env", "secret_search", RiskLevel.HIGH
        )
        self.assertEqual(route, HandoffRoute.OPENCLAW)

    def test_file_content_high_risk_entities_high(self):
        route = classify_handoff_task(
            "file_content", "cat creds.txt", "high_risk_entities", RiskLevel.HIGH
        )
        self.assertEqual(route, HandoffRoute.OPENCLAW)

    def test_prompt_sensitive_content_high(self):
        route = classify_handoff_task(
            "prompt", "", "prompt_sensitive_content", RiskLevel.HIGH
        )
        self.assertEqual(route, HandoffRoute.OPENCLAW)

    def test_unknown_source_unknown_policy_catchall(self):
        route = classify_handoff_task(
            "unknown_source", "whatever", "unknown_policy", RiskLevel.NONE
        )
        self.assertEqual(route, HandoffRoute.OPENCLAW)

    def test_file_content_unknown_policy_catchall(self):
        route = classify_handoff_task(
            "file_content", "cat x.txt", "some_unrecognised_policy", RiskLevel.MEDIUM
        )
        self.assertEqual(route, HandoffRoute.OPENCLAW)


# ---------------------------------------------------------------------------
# T006 — route_to_direct_inference() unit tests
# ---------------------------------------------------------------------------

class TestRouteToDirectInference(unittest.TestCase):

    def _config(self):
        return DirectInferenceConfig(
            base_url="http://192.168.1.10:11434",
            model="llama3.1:8b",
            think=False,
            temperature=0.1,
            timeout=30,
        )

    def _mock_ok_response(self, content="Summary: PII withheld."):
        mock = MagicMock()
        mock.status_code = 200
        mock.raise_for_status = MagicMock()
        mock.json.return_value = {"message": {"role": "assistant", "content": content, "thinking": ""}, "done": True}
        return mock

    def test_happy_path_returns_content_string(self):
        with patch("privacy_router.handoff_router.requests.post") as mock_post:
            mock_post.return_value = self._mock_ok_response("Summary: Names withheld.")
            result = route_to_direct_inference(self._config(), _req())
        self.assertEqual(result, "Summary: Names withheld.")

    def test_happy_path_request_body_contains_think_false(self):
        """FR-010: think: false MUST be present in the request body."""
        with patch("privacy_router.handoff_router.requests.post") as mock_post:
            mock_post.return_value = self._mock_ok_response()
            route_to_direct_inference(self._config(), _req())
        _, kwargs = mock_post.call_args
        body = kwargs.get("json") or mock_post.call_args[0][1] if mock_post.call_args[0][1:] else kwargs.get("json")
        # Support both positional and keyword json argument
        call_kwargs = mock_post.call_args[1]
        call_args = mock_post.call_args[0]
        sent_json = call_kwargs.get("json")
        if sent_json is None and len(call_args) > 1:
            sent_json = call_args[1]
        self.assertIsNotNone(sent_json, "requests.post must be called with json= argument")
        self.assertFalse(sent_json.get("think"), "think must be False in request body (FR-010)")

    def test_http_500_raises_runtime_error(self):
        import requests as req_lib
        with patch("privacy_router.handoff_router.requests.post") as mock_post:
            mock_post.return_value.raise_for_status.side_effect = req_lib.HTTPError("500")
            with self.assertRaises(RuntimeError):
                route_to_direct_inference(self._config(), _req())

    def test_timeout_raises_runtime_error(self):
        import requests as req_lib
        with patch("privacy_router.handoff_router.requests.post", side_effect=req_lib.Timeout("timed out")):
            with self.assertRaises(RuntimeError):
                route_to_direct_inference(self._config(), _req())

    def test_empty_content_raises_runtime_error(self):
        with patch("privacy_router.handoff_router.requests.post") as mock_post:
            mock_post.return_value = self._mock_ok_response("")
            with self.assertRaises(RuntimeError):
                route_to_direct_inference(self._config(), _req())

    def test_malformed_json_raises_runtime_error(self):
        import requests as req_lib
        with patch("privacy_router.handoff_router.requests.post") as mock_post:
            mock_post.return_value.raise_for_status = MagicMock()
            mock_post.return_value.json.side_effect = ValueError("No JSON")
            with self.assertRaises(RuntimeError):
                route_to_direct_inference(self._config(), _req())


# ---------------------------------------------------------------------------
# T007 — route_handoff() DIRECT path dispatch
# ---------------------------------------------------------------------------

class TestRouteHandoffDirect(unittest.TestCase):

    def test_direct_route_calls_route_to_direct_inference(self):
        req = _req(source="prompt", command="")
        dec = _decision(matched_policy="prompt_sensitive_content", risk_level=RiskLevel.LOW)

        with patch("privacy_router.handoff_router.route_to_direct_inference", return_value="Summary: ok.") as mock_direct, \
             patch("privacy_router.handoff_router.load_direct_inference_config") as mock_cfg:
            mock_cfg.return_value = DirectInferenceConfig(base_url="http://fake:11434")
            result = route_handoff(req, dec)

        mock_direct.assert_called_once()
        self.assertEqual(result, "Summary: ok.")

    def test_direct_route_does_not_call_route_to_local_agent(self):
        req = _req(source="prompt", command="")
        dec = _decision(matched_policy="prompt_sensitive_content", risk_level=RiskLevel.LOW)

        with patch("privacy_router.handoff_router.route_to_direct_inference", return_value="Summary: ok."), \
             patch("privacy_router.handoff_router.load_direct_inference_config") as mock_cfg, \
             patch("privacy_router.handoff_router.route_to_local_agent") as mock_openclaw:
            mock_cfg.return_value = DirectInferenceConfig(base_url="http://fake:11434")
            route_handoff(req, dec)

        mock_openclaw.assert_not_called()


# ---------------------------------------------------------------------------
# T015 — route_handoff() OPENCLAW path dispatch
# ---------------------------------------------------------------------------

class TestRouteHandoffOpenClaw(unittest.TestCase):

    def test_openclaw_route_calls_route_to_local_agent(self):
        req = _req(source="bash_command", command="cat ~/.ssh/config")
        dec = _decision(matched_policy="bounded_source_inspection", risk_level=RiskLevel.MEDIUM)

        with patch("privacy_router.handoff_router.route_to_local_agent", return_value="Summary: done.") as mock_agent, \
             patch("privacy_router.handoff_router.route_to_direct_inference") as mock_direct:
            result = route_handoff(req, dec)

        mock_agent.assert_called_once()
        mock_direct.assert_not_called()
        self.assertEqual(result, "Summary: done.")


# ---------------------------------------------------------------------------
# T018 — route_handoff() RuntimeError propagation
# ---------------------------------------------------------------------------

class TestRouteHandoffErrorPropagation(unittest.TestCase):

    def test_direct_path_runtime_error_propagates(self):
        req = _req(source="prompt", command="")
        dec = _decision(matched_policy="prompt_sensitive_content", risk_level=RiskLevel.LOW)

        with patch("privacy_router.handoff_router.route_to_direct_inference", side_effect=RuntimeError("ollama down")), \
             patch("privacy_router.handoff_router.load_direct_inference_config") as mock_cfg:
            mock_cfg.return_value = DirectInferenceConfig(base_url="http://fake:11434")
            with self.assertRaises(RuntimeError):
                route_handoff(req, dec)

    def test_openclaw_path_runtime_error_propagates(self):
        req = _req(source="bash_command", command="cat ~/.ssh/config")
        dec = _decision(matched_policy="bounded_source_inspection", risk_level=RiskLevel.MEDIUM)

        with patch("privacy_router.handoff_router.route_to_local_agent", side_effect=RuntimeError("openclaw down")):
            with self.assertRaises(RuntimeError):
                route_handoff(req, dec)


# ---------------------------------------------------------------------------
# T019 — load_direct_inference_config() failure cases
# ---------------------------------------------------------------------------

class TestLoadDirectInferenceConfig(unittest.TestCase):

    def test_missing_config_file_raises_runtime_error(self):
        with patch("privacy_router.handoff_router.CONFIG_PATH", Path("/nonexistent/path/direct_inference.json")):
            with self.assertRaises(RuntimeError) as ctx:
                load_direct_inference_config()
        self.assertIn("direct_inference.json", str(ctx.exception))

    def test_empty_base_url_raises_runtime_error(self):
        data = {"base_url": "", "model": "llama3.1:8b"}
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(data, f)
            tmp_path = Path(f.name)
        try:
            with patch("privacy_router.handoff_router.CONFIG_PATH", tmp_path):
                with self.assertRaises(RuntimeError) as ctx:
                    load_direct_inference_config()
            self.assertIn("base_url", str(ctx.exception))
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_missing_base_url_field_raises_runtime_error(self):
        data = {"model": "llama3.1:8b"}
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(data, f)
            tmp_path = Path(f.name)
        try:
            with patch("privacy_router.handoff_router.CONFIG_PATH", tmp_path):
                with self.assertRaises(RuntimeError) as ctx:
                    load_direct_inference_config()
            self.assertIn("base_url", str(ctx.exception))
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_valid_config_returns_direct_inference_config(self):
        data = {"base_url": "http://192.168.1.10:11434", "model": "llama3.1:8b"}
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(data, f)
            tmp_path = Path(f.name)
        try:
            with patch("privacy_router.handoff_router.CONFIG_PATH", tmp_path):
                config = load_direct_inference_config()
            self.assertEqual(config.base_url, "http://192.168.1.10:11434")
            self.assertEqual(config.model, "llama3.1:8b")
        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
