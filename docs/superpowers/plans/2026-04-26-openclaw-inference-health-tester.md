# OpenClaw Inference Health Tester Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a shared Python CLI under `/home/jack/agent-tools/openclaw/` that diagnoses the true runtime state of OpenClaw and its remote inference endpoint, with human-readable and JSON output.

**Architecture:** Use one small standard-library Python module as both the CLI entrypoint and the reusable check runner. The script shells out to `openclaw` for native diagnostics, uses direct HTTP requests for endpoint and inference checks, and returns normalized per-check results so both terminal users and future skills can consume the same output contract.

**Tech Stack:** Python 3, `venv`, `unittest`, `subprocess`, `urllib`, `json`

---

**Shared environment prerequisite:** Before any Python command in this plan, ensure `/home/jack/.venvs/shared-tools/` exists and activate it in the current shell session.

```bash
python3 -m venv /home/jack/.venvs/shared-tools
source /home/jack/.venvs/shared-tools/bin/activate
python --version
```

### Task 1: Create the shared tool layout and bootstrap tests

**Files:**
- Create: `/home/jack/agent-tools/openclaw/openclaw_healthcheck.py`
- Create: `/home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py`
- Create: `/home/jack/agent-tools/openclaw/README.md`

- [ ] **Step 1: Create the directory skeleton**

```bash
mkdir -p /home/jack/agent-tools/openclaw/tests
```

- [ ] **Step 2: Write the failing test file**

```python
import importlib.util
import pathlib
import unittest


MODULE_PATH = pathlib.Path("/home/jack/agent-tools/openclaw/openclaw_healthcheck.py")


def load_module():
    spec = importlib.util.spec_from_file_location("openclaw_healthcheck", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class OutputContractTests(unittest.TestCase):
    def test_build_result_has_expected_shape(self):
        module = load_module()
        result = module.build_result(
            name="gateway_health",
            status="pass",
            summary="gateway reachable",
            evidence={"exit_code": 0},
            duration_ms=12,
        )
        self.assertEqual(result["name"], "gateway_health")
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["summary"], "gateway reachable")
        self.assertEqual(result["evidence"]["exit_code"], 0)
        self.assertEqual(result["duration_ms"], 12)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `python -m unittest /home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py -v`
Expected: `FAILED` with `FileNotFoundError` or module load failure because `openclaw_healthcheck.py` does not exist yet.

- [ ] **Step 4: Write the minimal module and README**

```python
#!/usr/bin/env python3

from __future__ import annotations


def build_result(name: str, status: str, summary: str, evidence: dict, duration_ms: int) -> dict:
    return {
        "name": name,
        "status": status,
        "summary": summary,
        "evidence": evidence,
        "duration_ms": duration_ms,
    }


def main() -> int:
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

```markdown
# OpenClaw Healthcheck

Shared agent utility for diagnosing OpenClaw and remote inference health.
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `python -m unittest /home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py -v`
Expected: `OK`

- [ ] **Step 6: Commit the bootstrap**

```bash
git -C /home/jack add /home/jack/agent-tools/openclaw /home/jack/docs/superpowers/plans/2026-04-26-openclaw-inference-health-tester.md
git -C /home/jack commit -m "chore: bootstrap shared OpenClaw healthcheck tool"
```

### Task 2: Add CLI parsing, environment defaults, and summary rendering

**Files:**
- Modify: `/home/jack/agent-tools/openclaw/openclaw_healthcheck.py`
- Modify: `/home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py`
- Modify: `/home/jack/agent-tools/openclaw/README.md`

- [ ] **Step 1: Add failing tests for argument parsing and text rendering**

```python
class CliBehaviorTests(unittest.TestCase):
    def test_parse_args_uses_environment_defaults(self):
        module = load_module()
        env = {
            "OPENCLAW_HEALTHCHECK_ENDPOINT_URL": "http://example.test/v1/chat/completions",
            "OPENCLAW_HEALTHCHECK_MODEL": "demo-model",
            "OPENCLAW_HEALTHCHECK_AGENT": "main",
        }
        args = module.parse_args([], env=env)
        self.assertEqual(args.endpoint_url, "http://example.test/v1/chat/completions")
        self.assertEqual(args.model, "demo-model")
        self.assertEqual(args.agent, "main")

    def test_render_text_summary_includes_overall_and_check_names(self):
        module = load_module()
        payload = {
            "overall_status": "fail",
            "checks": [
                module.build_result("gateway_health", "fail", "gateway closed", {"exit_code": 1}, 10),
                module.build_result("endpoint_reachability", "pass", "endpoint reachable", {"http_status": 200}, 22),
            ],
            "root_causes": {"gateway": ["gateway closed"]},
        }
        rendered = module.render_text(payload)
        self.assertIn("Overall: fail", rendered)
        self.assertIn("gateway_health", rendered)
        self.assertIn("endpoint_reachability", rendered)
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m unittest /home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py -v`
Expected: `FAILED` with `AttributeError` for missing `parse_args` and `render_text`.

- [ ] **Step 3: Implement argument parsing and render helpers**

```python
import argparse
import json
import os


def parse_args(argv: list[str] | None = None, env: dict[str, str] | None = None) -> argparse.Namespace:
    env = env or os.environ
    parser = argparse.ArgumentParser(description="Diagnose OpenClaw and remote inference health.")
    parser.add_argument("--endpoint-url", default=env.get("OPENCLAW_HEALTHCHECK_ENDPOINT_URL"))
    parser.add_argument("--model", default=env.get("OPENCLAW_HEALTHCHECK_MODEL"))
    parser.add_argument("--agent", default=env.get("OPENCLAW_HEALTHCHECK_AGENT", "main"))
    parser.add_argument("--auth-header", default=env.get("OPENCLAW_HEALTHCHECK_AUTH_HEADER"))
    parser.add_argument("--api-key-env", default=env.get("OPENCLAW_HEALTHCHECK_API_KEY_ENV"))
    parser.add_argument("--timeout", type=float, default=float(env.get("OPENCLAW_HEALTHCHECK_TIMEOUT", "15")))
    parser.add_argument("--json", action="store_true", dest="json_output")
    parser.add_argument("--skip-a2a", action="store_true")
    parser.add_argument("--skip-doctor", action="store_true")
    return parser.parse_args(argv)


def render_text(payload: dict) -> str:
    lines = [f"Overall: {payload['overall_status']}"]
    for check in payload["checks"]:
        lines.append(f"- {check['name']}: {check['status']} - {check['summary']}")
    for bucket, hints in payload.get("root_causes", {}).items():
        if hints:
            lines.append(f"{bucket}: {', '.join(hints)}")
    return "\n".join(lines)


def emit_payload(payload: dict, json_output: bool) -> str:
    if json_output:
        return json.dumps(payload, indent=2, sort_keys=True)
    return render_text(payload)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m unittest /home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py -v`
Expected: `OK`

- [ ] **Step 5: Update the README with usage**

```markdown
# OpenClaw Healthcheck

Shared agent utility for diagnosing OpenClaw and remote inference health.

## Usage

```bash
python3 /home/jack/agent-tools/openclaw/openclaw_healthcheck.py --endpoint-url http://host:11434/v1/chat/completions --model qwen3:32b
python3 /home/jack/agent-tools/openclaw/openclaw_healthcheck.py --json --skip-a2a
```

## Environment Defaults

- `OPENCLAW_HEALTHCHECK_ENDPOINT_URL`
- `OPENCLAW_HEALTHCHECK_MODEL`
- `OPENCLAW_HEALTHCHECK_AGENT`
- `OPENCLAW_HEALTHCHECK_AUTH_HEADER`
- `OPENCLAW_HEALTHCHECK_API_KEY_ENV`
- `OPENCLAW_HEALTHCHECK_TIMEOUT`
```

- [ ] **Step 6: Commit the CLI skeleton**

```bash
git -C /home/jack add /home/jack/agent-tools/openclaw
git -C /home/jack commit -m "feat: add shared OpenClaw healthcheck CLI skeleton"
```

### Task 3: Add subprocess-based OpenClaw checks and auth profile inspection

**Files:**
- Modify: `/home/jack/agent-tools/openclaw/openclaw_healthcheck.py`
- Modify: `/home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py`

- [ ] **Step 1: Add failing tests for command execution and auth profile checks**

```python
class OpenClawChecksTests(unittest.TestCase):
    def test_run_command_captures_failure_details(self):
        module = load_module()

        class FakeCompleted:
            def __init__(self):
                self.returncode = 1
                self.stdout = ""
                self.stderr = "gateway closed"

        def fake_run(*_args, **_kwargs):
            return FakeCompleted()

        result = module.run_command(["openclaw", "gateway", "call", "health"], timeout=5, runner=fake_run)
        self.assertEqual(result["returncode"], 1)
        self.assertIn("gateway closed", result["stderr"])

    def test_check_auth_profile_reports_missing_file(self):
        module = load_module()
        result = module.check_auth_profile("main", home="/tmp/does-not-exist-home")
        self.assertEqual(result["status"], "fail")
        self.assertIn("auth-profiles.json", result["summary"])
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m unittest /home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py -v`
Expected: `FAILED` with missing `run_command` and `check_auth_profile`.

- [ ] **Step 3: Implement command and auth-profile checks**

```python
import pathlib
import subprocess
import time


def run_command(argv: list[str], timeout: float, runner=None) -> dict:
    runner = runner or subprocess.run
    started = time.perf_counter()
    try:
        completed = runner(argv, capture_output=True, text=True, timeout=timeout, check=False)
        duration_ms = int((time.perf_counter() - started) * 1000)
        return {
            "argv": argv,
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "timed_out": False,
            "duration_ms": duration_ms,
        }
    except subprocess.TimeoutExpired as exc:
        duration_ms = int((time.perf_counter() - started) * 1000)
        return {
            "argv": argv,
            "returncode": None,
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "timed_out": True,
            "duration_ms": duration_ms,
        }


def check_auth_profile(agent: str, home: str | None = None) -> dict:
    home_path = pathlib.Path(home or pathlib.Path.home())
    auth_path = home_path / ".openclaw" / "agents" / agent / "agent" / "auth-profiles.json"
    if not auth_path.exists():
        return build_result(
            "auth_profile_presence",
            "fail",
            f"missing auth profile file: {auth_path}",
            {"path": str(auth_path)},
            0,
        )
    return build_result(
        "auth_profile_presence",
        "pass",
        f"auth profile file present: {auth_path}",
        {"path": str(auth_path)},
        0,
    )
```

- [ ] **Step 4: Add check functions for CLI, gateway, doctor, and sessions**

```python
def check_cli_available(timeout: float) -> dict:
    result = run_command(["openclaw", "--help"], timeout=timeout)
    status = "pass" if result["returncode"] == 0 else "fail"
    summary = "openclaw CLI available" if status == "pass" else "openclaw CLI unavailable"
    return build_result("cli_availability", status, summary, result, result["duration_ms"])


def check_gateway_health(timeout: float) -> dict:
    result = run_command(["openclaw", "gateway", "call", "health"], timeout=timeout)
    status = "pass" if result["returncode"] == 0 else "fail"
    summary = "gateway health responded" if status == "pass" else "gateway health check failed"
    return build_result("gateway_health", status, summary, result, result["duration_ms"])


def check_doctor(timeout: float) -> dict:
    result = run_command(["openclaw", "doctor"], timeout=timeout)
    status = "pass" if result["returncode"] == 0 else "warn"
    summary = "openclaw doctor completed" if result["returncode"] == 0 else "openclaw doctor reported issues"
    return build_result("doctor_summary", status, summary, result, result["duration_ms"])


def check_sessions(agent: str, timeout: float) -> dict:
    result = run_command(["openclaw", "sessions", "--agent", agent], timeout=timeout)
    status = "pass" if result["returncode"] == 0 else "fail"
    summary = f"session listing succeeded for agent {agent}" if status == "pass" else f"session listing failed for agent {agent}"
    return build_result("agent_session_visibility", status, summary, result, result["duration_ms"])
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python -m unittest /home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py -v`
Expected: `OK`

- [ ] **Step 6: Commit the OpenClaw checks**

```bash
git -C /home/jack add /home/jack/agent-tools/openclaw
git -C /home/jack commit -m "feat: add OpenClaw command and auth checks"
```

### Task 4: Add endpoint reachability, server-state inspection, model detection, and direct inference checks

**Files:**
- Modify: `/home/jack/agent-tools/openclaw/openclaw_healthcheck.py`
- Modify: `/home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py`

- [ ] **Step 1: Add failing tests for HTTP probes**

```python
class EndpointChecksTests(unittest.TestCase):
    def test_build_headers_prefers_explicit_header(self):
        module = load_module()
        headers = module.build_headers("Bearer token-123", None, {})
        self.assertEqual(headers["Authorization"], "Bearer token-123")

    def test_check_endpoint_reachability_success(self):
        module = load_module()

        class FakeResponse:
            status = 200

            def read(self):
                return b'{"ok": true}'

        def fake_urlopen(request, timeout):
            return FakeResponse()

        result = module.check_endpoint_reachability("http://example.test/health", {}, 5, urlopen=fake_urlopen)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["evidence"]["http_status"], 200)

    def test_check_server_state_warns_when_model_is_not_fully_on_gpu(self):
        module = load_module()

        def fake_http_get(_url, _timeout, _headers):
            body = json.dumps(
                {
                    "models": [
                        {
                            "name": "qwen3:32b",
                            "size": 100,
                            "size_vram": 80,
                            "context_length": 65536,
                            "details": {
                                "quantization_level": "Q4_K_M",
                                "parameter_size": "32B",
                            },
                        }
                    ]
                }
            )
            return 200, body, ""

        result = module.check_server_state("http://example.test", "qwen3:32b", 5, {}, http_get_fn=fake_http_get)
        self.assertEqual(result["status"], "warn")
        self.assertIn("VRAM", result["summary"])
        self.assertIn("Only 80%", result["evidence"])
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m unittest /home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py -v`
Expected: `FAILED` with missing `build_headers`, `check_endpoint_reachability`, or `check_server_state`.

- [ ] **Step 3: Implement HTTP helpers and endpoint checks**

```python
import urllib.error
import urllib.request


def build_headers(auth_header: str | None, api_key_env: str | None, env: dict[str, str] | None = None) -> dict[str, str]:
    env = env or os.environ
    headers = {"Content-Type": "application/json"}
    if auth_header:
        headers["Authorization"] = auth_header
    elif api_key_env and env.get(api_key_env):
        headers["Authorization"] = f"Bearer {env[api_key_env]}"
    return headers


def check_endpoint_reachability(endpoint_url: str, headers: dict[str, str], timeout: float, urlopen=None) -> dict:
    opener = urlopen or urllib.request.urlopen
    started = time.perf_counter()
    request = urllib.request.Request(endpoint_url, headers=headers, method="GET")
    try:
        response = opener(request, timeout=timeout)
        duration_ms = int((time.perf_counter() - started) * 1000)
        return build_result(
            "endpoint_reachability",
            "pass",
            "endpoint reachable",
            {"http_status": getattr(response, "status", None)},
            duration_ms,
        )
    except urllib.error.HTTPError as exc:
        duration_ms = int((time.perf_counter() - started) * 1000)
        return build_result(
            "endpoint_reachability",
            "warn",
            f"endpoint reachable but returned HTTP {exc.code}",
            {"http_status": exc.code, "reason": str(exc)},
            duration_ms,
        )
    except Exception as exc:
        duration_ms = int((time.perf_counter() - started) * 1000)
        return build_result(
            "endpoint_reachability",
            "fail",
            f"endpoint request failed: {exc}",
            {"error": type(exc).__name__, "message": str(exc)},
            duration_ms,
        )


def http_get(url: str, timeout: float, headers: dict[str, str], urlopen=None) -> tuple[int, str, str]:
    opener = urlopen or urllib.request.urlopen
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        response = opener(request, timeout=timeout)
        return getattr(response, "status", 200), response.read().decode("utf-8"), ""
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if hasattr(exc, "read") else ""
        return exc.code, body, str(exc)
    except Exception as exc:
        return -1, "", str(exc)


def check_server_state(
    base_url: str,
    model: str,
    timeout: float,
    auth_headers: dict[str, str],
    http_get_fn=http_get,
) -> dict:
    t = time.perf_counter()
    status, body, err = http_get_fn(base_url.rstrip("/") + "/api/ps", timeout, auth_headers)
    dur = int((time.perf_counter() - t) * 1000)

    if status == -1:
        return build_result("server_state", "fail", f"Could not reach /api/ps: {err}", "", dur)
    if status != 200:
        return build_result("server_state", "fail", f"/api/ps returned HTTP {status}", body[:100], dur)

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return build_result("server_state", "fail", "Invalid JSON from /api/ps", body[:100], dur)

    loaded = data.get("models", [])
    if not loaded:
        return build_result(
            "server_state",
            "warn",
            "No model currently loaded — first request will incur cold-start delay",
            "",
            dur,
        )

    target = next((m for m in loaded if model in m.get("name", "")), None)
    if not target:
        names = [m.get("name") for m in loaded]
        return build_result(
            "server_state",
            "warn",
            f"Expected model '{model}' not loaded — found: {names}",
            "",
            dur,
        )

    details = target.get("details", {})
    size_total = target.get("size", 0)
    size_vram = target.get("size_vram", 0)
    ctx = target.get("context_length", 0)
    quant = details.get("quantization_level", "unknown")
    params = details.get("parameter_size", "unknown")

    gpu_pct = (size_vram / size_total * 100) if size_total else 0
    total_gb = size_total / 1024**3 if size_total else 0
    vram_gb = size_vram / 1024**3 if size_vram else 0

    issues = []
    if gpu_pct < 95:
        issues.append(f"Only {gpu_pct:.0f}% on GPU ({vram_gb:.1f}/{total_gb:.1f} GB) — expect CPU offload slowdown")
    if ctx > 32768:
        issues.append(f"Context size {ctx} is large — client may be requesting more than needed")

    status_str = "pass" if not issues else "warn"
    summary = f"{params} {quant} — {vram_gb:.1f}/{total_gb:.1f} GB in VRAM ({gpu_pct:.0f}% GPU), ctx={ctx}"
    evidence = "\n".join(issues)
    return build_result("server_state", status_str, summary, evidence, dur)
```

- [ ] **Step 4: Implement model and inference probes**

```python
def check_model_availability(endpoint_url: str, model: str, headers: dict[str, str], timeout: float, urlopen=None) -> dict:
    if not model:
        return build_result("model_availability", "skip", "model not provided", {}, 0)
    models_url = endpoint_url.rsplit("/", 1)[0] + "/models"
    opener = urlopen or urllib.request.urlopen
    request = urllib.request.Request(models_url, headers=headers, method="GET")
    try:
        response = opener(request, timeout=timeout)
        payload = json.loads(response.read().decode("utf-8"))
        names = [item.get("id") for item in payload.get("data", []) if isinstance(item, dict)]
        if model in names:
            return build_result("model_availability", "pass", f"model available: {model}", {"models": names}, 0)
        return build_result("model_availability", "fail", f"model not listed: {model}", {"models": names}, 0)
    except Exception as exc:
        return build_result("model_availability", "warn", f"model listing unavailable: {exc}", {"error": str(exc)}, 0)


def check_direct_inference(endpoint_url: str, model: str, headers: dict[str, str], timeout: float, urlopen=None) -> dict:
    if not endpoint_url or not model:
        return build_result("direct_inference_roundtrip", "skip", "endpoint URL or model missing", {}, 0)
    opener = urlopen or urllib.request.urlopen
    body = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": "Reply with OK."}],
            "max_tokens": 8,
        }
    ).encode("utf-8")
    request = urllib.request.Request(endpoint_url, data=body, headers=headers, method="POST")
    started = time.perf_counter()
    try:
        response = opener(request, timeout=timeout)
        payload = json.loads(response.read().decode("utf-8"))
        duration_ms = int((time.perf_counter() - started) * 1000)
        return build_result("direct_inference_roundtrip", "pass", "inference request succeeded", {"response": payload}, duration_ms)
    except Exception as exc:
        duration_ms = int((time.perf_counter() - started) * 1000)
        return build_result("direct_inference_roundtrip", "fail", f"inference request failed: {exc}", {"error": str(exc)}, duration_ms)
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python -m unittest /home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py -v`
Expected: `OK`

- [ ] **Step 6: Commit the endpoint checks**

```bash
git -C /home/jack add /home/jack/agent-tools/openclaw
git -C /home/jack commit -m "feat: add endpoint and inference health checks"
```

### Task 5: Add A2A check, orchestration, exit codes, and end-to-end tests

**Files:**
- Modify: `/home/jack/agent-tools/openclaw/openclaw_healthcheck.py`
- Modify: `/home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py`
- Modify: `/home/jack/agent-tools/openclaw/README.md`

- [ ] **Step 1: Add failing tests for orchestrating the full suite**

```python
class SuiteTests(unittest.TestCase):
    def test_determine_exit_code_fails_on_required_failure(self):
        module = load_module()
        payload = {
            "checks": [
                module.build_result("cli_availability", "pass", "ok", {}, 1),
                module.build_result("gateway_health", "fail", "bad", {}, 1),
            ]
        }
        self.assertEqual(module.determine_exit_code(payload), 1)

    def test_run_suite_skips_a2a_when_requested(self):
        module = load_module()

        def fake_check(*_args, **_kwargs):
            return module.build_result("placeholder", "pass", "ok", {}, 1)

        payload = module.run_suite(
            args=type("Args", (), {
                "endpoint_url": "http://example.test/v1/chat/completions",
                "model": "demo-model",
                "agent": "main",
                "auth_header": None,
                "api_key_env": None,
                "timeout": 5,
                "skip_a2a": True,
                "skip_doctor": True,
            })(),
            cli_check=fake_check,
            gateway_check=fake_check,
            doctor_check=fake_check,
            sessions_check=fake_check,
            auth_check=fake_check,
            endpoint_check=fake_check,
            model_check=fake_check,
            inference_check=fake_check,
            a2a_check=fake_check,
        )
        self.assertEqual(payload["checks"][-1]["name"], "local_a2a_handoff")
        self.assertEqual(payload["checks"][-1]["status"], "skip")

    def test_build_hints_captures_server_warnings(self):
        module = load_module()
        checks = [
            module.build_result("server_state", "warn", "server loaded with caveats", "Only 80% on GPU", 1),
        ]
        hints = module.build_hints(checks)
        self.assertEqual(hints["server"], ["Only 80% on GPU"])
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m unittest /home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py -v`
Expected: `FAILED` with missing `build_hints`, `determine_exit_code`, or `run_suite`.

- [ ] **Step 3: Implement the A2A check and suite runner**

```python
def check_local_a2a(agent: str, timeout: float) -> dict:
    message = (
        "A2A Request:\n"
        "Task: Confirm local OpenClaw handoff path works.\n"
        "Needed context: Non-sensitive healthcheck.\n"
        "Sensitive fields: none.\n"
        "Allowed return: short confirmation or concrete error.\n"
        "Output shape: concise bullets.\n"
    )
    result = run_command(["openclaw", "agent", "--agent", agent, "--local", "-m", message], timeout=timeout)
    status = "pass" if result["returncode"] == 0 and (result["stdout"] or "").strip() else "fail"
    summary = "local A2A handoff returned output" if status == "pass" else "local A2A handoff failed or returned no usable output"
    return build_result("local_a2a_handoff", status, summary, result, result["duration_ms"])


def run_suite(
    args,
    cli_check=check_cli_available,
    gateway_check=check_gateway_health,
    doctor_check=check_doctor,
    sessions_check=check_sessions,
    auth_check=check_auth_profile,
    endpoint_check=check_endpoint_reachability,
    server_check=check_server_state,
    model_check=check_model_availability,
    inference_check=check_direct_inference,
    a2a_check=check_local_a2a,
) -> dict:
    headers = build_headers(args.auth_header, args.api_key_env)
    checks = [cli_check(args.timeout), gateway_check(args.timeout)]
    if args.skip_doctor:
        checks.append(build_result("doctor_summary", "skip", "doctor check skipped", {}, 0))
    else:
        checks.append(doctor_check(args.timeout))
    checks.append(sessions_check(args.agent, args.timeout))
    checks.append(auth_check(args.agent))
    endpoint_result = endpoint_check(args.endpoint_url, headers, args.timeout)
    checks.append(endpoint_result)
    base_url = args.endpoint_url.rsplit("/v1/", 1)[0] if args.endpoint_url and "/v1/" in args.endpoint_url else args.endpoint_url
    endpoint_ok = endpoint_result["status"] in {"pass", "warn"}
    if base_url and endpoint_ok:
        checks.append(server_check(base_url, args.model, args.timeout, headers))
    else:
        checks.append(build_result("server_state", "skip", "Skipped — endpoint unreachable or not configured", "", 0))
    checks.append(model_check(args.endpoint_url, args.model, headers, args.timeout))
    checks.append(inference_check(args.endpoint_url, args.model, headers, args.timeout))
    if args.skip_a2a:
        checks.append(build_result("local_a2a_handoff", "skip", "local A2A check skipped", {}, 0))
    else:
        checks.append(a2a_check(args.agent, args.timeout))
    root_causes = build_hints(checks)
    failing = [check for check in checks if check["status"] == "fail"]
    return {
        "overall_status": "pass" if not failing else "fail",
        "checks": checks,
        "root_causes": root_causes,
    }


def build_hints(checks: list[dict]) -> dict:
    hints = {"gateway": [], "auth": [], "agent_config": [], "endpoint": [], "server": [], "model": [], "a2a": []}
    by_name = {check["name"]: check for check in checks}

    gateway = by_name.get("gateway_health")
    if gateway and gateway["status"] == "fail":
        hints["gateway"].append(gateway["summary"])

    auth = by_name.get("auth_profile_presence")
    if auth and auth["status"] == "fail":
        hints["auth"].append(auth["summary"])

    agent_config = by_name.get("agent_session_visibility")
    if agent_config and agent_config["status"] == "fail":
        hints["agent_config"].append(agent_config["summary"])

    endpoint = by_name.get("endpoint_reachability")
    if endpoint and endpoint["status"] in {"fail", "warn"}:
        hints["endpoint"].append(endpoint["summary"])

    server = by_name.get("server_state")
    if server and server["status"] == "warn" and server["evidence"]:
        for line in str(server["evidence"]).splitlines():
            hints["server"].append(line)
    elif server and server["status"] == "fail":
        hints["server"].append(server["summary"])

    model = by_name.get("model_availability")
    if model and model["status"] in {"fail", "warn"}:
        hints["model"].append(model["summary"])

    a2a = by_name.get("local_a2a_handoff")
    if a2a and a2a["status"] == "fail":
        hints["a2a"].append(a2a["summary"])

    return hints


def determine_exit_code(payload: dict) -> int:
    return 1 if payload["overall_status"] == "fail" else 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    payload = run_suite(args)
    print(emit_payload(payload, args.json_output))
    return determine_exit_code(payload)
```

- [ ] **Step 4: Run unit tests and the live dry runs**

Run: `python -m unittest /home/jack/agent-tools/openclaw/tests/test_openclaw_healthcheck.py -v`
Expected: `OK`

Run: `python /home/jack/agent-tools/openclaw/openclaw_healthcheck.py --endpoint-url http://127.0.0.1:11434/v1/chat/completions --model qwen3:32b --skip-a2a`
Expected: human-readable output with per-check statuses and a non-zero exit if the environment is still broken.

Run: `python /home/jack/agent-tools/openclaw/openclaw_healthcheck.py --endpoint-url http://127.0.0.1:11434/v1/chat/completions --model qwen3:32b --json`
Expected: valid JSON payload with `overall_status`, `checks`, and `root_causes`.

- [ ] **Step 5: Finalize the README**

```markdown
## Checks

- OpenClaw CLI availability
- gateway health
- doctor summary
- agent session visibility
- auth profile presence
- endpoint reachability
- server state
- model availability
- direct inference round-trip
- local A2A handoff

## Exit Codes

- `0`: all required checks passed
- `1`: one or more required checks failed
- `2`: usage or internal error
```

- [ ] **Step 6: Commit the complete tool**

```bash
git -C /home/jack add /home/jack/agent-tools/openclaw
git -C /home/jack commit -m "feat: add shared OpenClaw inference health tester"
```
