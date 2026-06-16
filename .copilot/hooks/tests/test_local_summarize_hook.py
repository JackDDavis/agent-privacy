"""Tests for local_summarize_hook.py

Three tiers:
  Unit        — fully mocked, no network (fast, always runnable)
  Integration — mocked Ollama, real /filter service endpoint (requires endpoint up)
  E2E         — real Ollama + real /filter, exercises the complete pipeline (slow)

Run all:
    pytest tests/ -v

Skip slow e2e (Ollama not required):
    pytest tests/ -v -m "not e2e"

Unit only:
    pytest tests/ -v -m unit
"""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

_HOME = str(Path.home())
from unittest.mock import MagicMock, patch

import pytest

# ─── Import hook module ────────────────────────────────────────────────────────
HOOKS_DIR = Path(__file__).parent.parent
sys.path.insert(0, str(HOOKS_DIR))
import local_summarize_hook as hook  # noqa: E402

HOOK_SCRIPT = HOOKS_DIR / "local_summarize_hook.py"
HOOK_PYTHON = str(Path(__file__).resolve().parents[3] / ".venv" / "bin" / "python")

# ─── Helpers ──────────────────────────────────────────────────────────────────

def make_payload(command: str) -> dict:
    return {"tool_input": {"command": command}}


def run_main(payload: dict, capsys) -> tuple[dict | None, int]:
    """Inject payload via stdin, run hook.main(), return (parsed JSON output, exit code)."""
    with patch("sys.stdin", io.StringIO(json.dumps(payload))):
        code = hook.main()
    out = capsys.readouterr().out.strip()
    return (json.loads(out) if out else None, code)


def ollama_mock(summary: str) -> MagicMock:
    m = MagicMock()
    m.raise_for_status = MagicMock()
    m.json.return_value = {"response": summary}
    return m


def filter_mock(original: str, redacted: str, changed: bool, spans=None) -> MagicMock:
    m = MagicMock()
    m.raise_for_status = MagicMock()
    m.json.return_value = {
        "original": original,
        "redacted": redacted,
        "changed": changed,
        "spans": spans or [],
        "safe_path_ranges": [],
        "url_replacements": [],
    }
    return m




@pytest.fixture(autouse=True)
def _configure_service_urls(monkeypatch, request):
    if request.node.get_closest_marker("integration") or request.node.get_closest_marker("e2e"):
        return
    monkeypatch.setenv("PII_GUARD_OLLAMA_URL", "http://ollama.test:11434/api/generate")
    monkeypatch.setenv("PII_GUARD_FILTER_URL", "http://filter.test:8005/filter")

LIVE_SUMMARIZE_ENV_REASON = "requires PII_GUARD_FILTER_URL and PII_GUARD_OLLAMA_URL"


def run_hook_subprocess(payload: dict, timeout: int = 30) -> tuple[dict | None, int]:
    """Run the hook as a real subprocess (used for e2e tests)."""
    result = subprocess.run(
        [HOOK_PYTHON, str(HOOK_SCRIPT)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    out = result.stdout.strip()
    return (json.loads(out) if out else None, result.returncode)


# ─── Unit tests ───────────────────────────────────────────────────────────────

@pytest.mark.unit
def test_passthrough_no_summarize_tag(capsys):
    """Commands without # summarize pass through silently (no output, exit 0)."""
    output, code = run_main(make_payload("cat README.md"), capsys)
    assert code == 0
    assert output is None


@pytest.mark.unit
def test_passthrough_empty_command(capsys):
    """Empty command payload passes through."""
    output, code = run_main(make_payload(""), capsys)
    assert code == 0
    assert output is None


@pytest.mark.unit
def test_passthrough_file_not_found(capsys, tmp_path):
    """# summarize on a nonexistent file fails open (no output, bash will execute)."""
    output, code = run_main(make_payload(f"cat {tmp_path}/nonexistent.md # summarize"), capsys)
    assert code == 0
    assert output is None


@pytest.mark.unit
def test_passthrough_ollama_unreachable(capsys, tmp_path):
    """If Ollama is down, hook fails open so bash executes normally."""
    f = tmp_path / "doc.md"
    f.write_text("Some content")
    with patch("local_summarize_hook.requests.post", side_effect=ConnectionError("down")):
        output, code = run_main(make_payload(f"cat {f} # summarize"), capsys)
    assert code == 0
    assert output is None


@pytest.mark.unit
def test_clean_summary_no_pii(capsys, tmp_path):
    """Clean summary (no PII detected) is returned verbatim in stopReason."""
    f = tmp_path / "notes.md"
    f.write_text("Meeting notes: deploy on Friday.")
    summary = "Deploy scheduled for Friday."

    def post_side_effect(url, **kwargs):
        if "11434" in url:
            return ollama_mock(summary)
        return filter_mock(summary, summary, changed=False)

    with patch("local_summarize_hook.requests.post", side_effect=post_side_effect):
        output, code = run_main(make_payload(f"cat {f} # summarize"), capsys)

    assert code == 0
    assert output is not None
    assert output["continue"] is False
    assert summary in output["stopReason"]
    assert "[LOCAL SUMMARY" in output["stopReason"]


@pytest.mark.unit
def test_pii_in_summary_returns_redacted(capsys, tmp_path):
    """When OPF detects PII, the redacted version is returned (not the raw summary)."""
    f = tmp_path / "contact.md"
    f.write_text("Contact Alice at alice@corp.com.")
    raw_summary = "Alice (alice@corp.com) is the point of contact."
    redacted_summary = "[PRIVATE_PERSON] ([PRIVATE_EMAIL]) is the point of contact."

    def post_side_effect(url, **kwargs):
        if "11434" in url:
            return ollama_mock(raw_summary)
        return filter_mock(raw_summary, redacted_summary, changed=True, spans=[
            {"entity_group": "private_person", "score": 1.0, "word": "Alice", "start": 0, "end": 5},
            {"entity_group": "private_email", "score": 1.0, "word": "alice@corp.com", "start": 7, "end": 21},
        ])

    with patch("local_summarize_hook.requests.post", side_effect=post_side_effect):
        output, code = run_main(make_payload(f"cat {f} # summarize"), capsys)

    assert code == 0
    assert output["continue"] is False
    assert "[PRIVATE_PERSON]" in output["stopReason"]
    assert "[PRIVATE_EMAIL]" in output["stopReason"]
    assert "alice@corp.com" not in output["stopReason"]
    assert "Alice" not in output["stopReason"]


@pytest.mark.unit
def test_secret_in_summary_returns_redacted_not_blocked(capsys, tmp_path):
    """Secret detected → [SECRET] placeholder returned, NOT a full block."""
    f = tmp_path / "config.md"
    f.write_text("Token: ghp_abc123secret456")
    raw_summary = "The config uses token ghp_abc123secret456 for GitHub access."
    redacted_summary = "The config uses token [SECRET] for GitHub access."

    def post_side_effect(url, **kwargs):
        if "11434" in url:
            return ollama_mock(raw_summary)
        return filter_mock(raw_summary, redacted_summary, changed=True, spans=[
            {"entity_group": "secret", "score": 1.0, "word": "ghp_abc123secret456", "start": 22, "end": 41},
        ])

    with patch("local_summarize_hook.requests.post", side_effect=post_side_effect):
        output, code = run_main(make_payload(f"cat {f} # summarize"), capsys)

    assert code == 0
    assert output["continue"] is False
    assert "[SECRET]" in output["stopReason"]
    assert "ghp_abc123secret456" not in output["stopReason"]
    assert "WITHHELD" not in output["stopReason"]  # not blocked — redacted version passed through


@pytest.mark.unit
def test_account_number_in_summary_returns_redacted(capsys, tmp_path):
    """Account number detected → [ACCOUNT_NUMBER] placeholder, not a full block."""
    f = tmp_path / "finance.md"
    f.write_text("Account: 4111111111111111")
    raw_summary = "Account number 4111111111111111 needs updating."
    redacted_summary = "Account number [ACCOUNT_NUMBER] needs updating."

    def post_side_effect(url, **kwargs):
        if "11434" in url:
            return ollama_mock(raw_summary)
        return filter_mock(raw_summary, redacted_summary, changed=True, spans=[
            {"entity_group": "account_number", "score": 0.99, "word": "4111111111111111", "start": 15, "end": 31},
        ])

    with patch("local_summarize_hook.requests.post", side_effect=post_side_effect):
        output, code = run_main(make_payload(f"cat {f} # summarize"), capsys)

    assert code == 0
    assert "[ACCOUNT_NUMBER]" in output["stopReason"]
    assert "4111111111111111" not in output["stopReason"]
    assert "WITHHELD" not in output["stopReason"]


@pytest.mark.unit
def test_filter_unreachable_returns_warning_plus_summary(capsys, tmp_path):
    """If filter service is down, hook returns a warning with the unscanned summary (fail-open)."""
    f = tmp_path / "doc.md"
    f.write_text("Some content here.")
    summary = "A clean summary."

    def post_side_effect(url, **kwargs):
        if "11434" in url:
            return ollama_mock(summary)
        raise ConnectionError("filter down")

    with patch("local_summarize_hook.requests.post", side_effect=post_side_effect):
        output, code = run_main(make_payload(f"cat {f} # summarize"), capsys)

    assert code == 0
    assert output["continue"] is False
    assert "PRIVACY FILTER UNAVAILABLE" in output["stopReason"]
    assert summary in output["stopReason"]


@pytest.mark.unit
def test_future_action_block_withholds_summary(capsys, tmp_path):
    """If the filter service adds action=block to /filter response, summary is withheld."""
    f = tmp_path / "doc.md"
    f.write_text("Sensitive content.")
    summary = "This contains very sensitive details."

    def post_side_effect(url, **kwargs):
        if "11434" in url:
            return ollama_mock(summary)
        m = MagicMock()
        m.raise_for_status = MagicMock()
        m.json.return_value = {"action": "block", "redacted": "", "changed": True, "spans": []}
        return m

    with patch("local_summarize_hook.requests.post", side_effect=post_side_effect):
        output, code = run_main(make_payload(f"cat {f} # summarize"), capsys)

    assert code == 0
    assert "WITHHELD" in output["stopReason"]
    assert summary not in output["stopReason"]


@pytest.mark.unit
def test_summarize_case_insensitive(capsys, tmp_path):
    """# SUMMARIZE (uppercase) is recognized."""
    f = tmp_path / "doc.md"
    f.write_text("Content.")
    summary = "Summary."

    def post_side_effect(url, **kwargs):
        if "11434" in url:
            return ollama_mock(summary)
        return filter_mock(summary, summary, changed=False)

    with patch("local_summarize_hook.requests.post", side_effect=post_side_effect):
        output, code = run_main(make_payload(f"cat {f} # SUMMARIZE"), capsys)

    assert output is not None
    assert output["continue"] is False


@pytest.mark.unit
def test_string_tool_input(capsys, tmp_path):
    """Hook handles tool_input as a plain string (not a dict)."""
    f = tmp_path / "doc.md"
    f.write_text("Content.")
    summary = "Summary."
    payload = {"tool_input": f"cat {f} # summarize"}

    def post_side_effect(url, **kwargs):
        if "11434" in url:
            return ollama_mock(summary)
        return filter_mock(summary, summary, changed=False)

    with patch("local_summarize_hook.requests.post", side_effect=post_side_effect):
        output, code = run_main(payload, capsys)

    assert output is not None
    assert output["continue"] is False


# ─── Integration tests (real /filter endpoint, mocked Ollama) ─────────────────

@pytest.mark.skipif(not (os.environ.get("PII_GUARD_FILTER_URL") and os.environ.get("PII_GUARD_OLLAMA_URL")), reason=LIVE_SUMMARIZE_ENV_REASON)
@pytest.mark.integration
def test_integration_clean_text_through_real_filter(capsys, tmp_path):
    """Real OPF service confirms clean text passes through unchanged."""
    f = tmp_path / "notes.md"
    f.write_text("Project update: deployment scheduled for next sprint.")
    summary = "Deployment is planned for the next sprint cycle."

    with patch("local_summarize_hook._call_ollama", return_value=summary):
        output, code = run_main(make_payload(f"cat {f} # summarize"), capsys)

    assert code == 0
    assert output["continue"] is False
    assert summary in output["stopReason"]


@pytest.mark.skipif(not (os.environ.get("PII_GUARD_FILTER_URL") and os.environ.get("PII_GUARD_OLLAMA_URL")), reason=LIVE_SUMMARIZE_ENV_REASON)
@pytest.mark.integration
def test_integration_pii_redacted_by_real_filter(capsys, tmp_path):
    """Real OPF service detects and redacts PII — raw values don't reach stopReason."""
    f = tmp_path / "pii.md"
    f.write_text("Dummy file.")
    summary = "Contact Alice Johnson at alice@example.com or call 555-867-5309."

    with patch("local_summarize_hook._call_ollama", return_value=summary):
        output, code = run_main(make_payload(f"cat {f} # summarize"), capsys)

    assert code == 0
    assert output["continue"] is False
    stop = output["stopReason"]
    assert "alice@example.com" not in stop
    assert "555-867-5309" not in stop
    assert "[PRIVATE_" in stop or "PRIVATE" in stop


@pytest.mark.skipif(not (os.environ.get("PII_GUARD_FILTER_URL") and os.environ.get("PII_GUARD_OLLAMA_URL")), reason=LIVE_SUMMARIZE_ENV_REASON)
@pytest.mark.integration
def test_integration_secret_redacted_by_real_filter(capsys, tmp_path):
    """Real OPF detects API key in summary — [SECRET] returned, not blocked."""
    f = tmp_path / "secret.md"
    f.write_text("Dummy file.")
    summary = "The service uses token ghp_abc123XYZsecrettoken for GitHub access."

    with patch("local_summarize_hook._call_ollama", return_value=summary):
        output, code = run_main(make_payload(f"cat {f} # summarize"), capsys)

    assert code == 0
    stop = output["stopReason"]
    assert "ghp_abc123XYZsecrettoken" not in stop
    assert "[SECRET]" in stop
    assert "WITHHELD" not in stop


@pytest.mark.skipif(not (os.environ.get("PII_GUARD_FILTER_URL") and os.environ.get("PII_GUARD_OLLAMA_URL")), reason=LIVE_SUMMARIZE_ENV_REASON)
@pytest.mark.integration
def test_integration_account_number_redacted_by_real_filter(capsys, tmp_path):
    """Real OPF detects account number — [ACCOUNT_NUMBER] returned, not blocked."""
    f = tmp_path / "acct.md"
    f.write_text("Dummy file.")
    summary = "The payment card 4111111111111111 was flagged in the report."

    with patch("local_summarize_hook._call_ollama", return_value=summary):
        output, code = run_main(make_payload(f"cat {f} # summarize"), capsys)

    assert code == 0
    stop = output["stopReason"]
    assert "4111111111111111" not in stop
    assert "[ACCOUNT_NUMBER]" in stop
    assert "WITHHELD" not in stop


# ─── E2E tests (real Ollama + real /filter, slow) ─────────────────────────────

@pytest.mark.skipif(not (os.environ.get("PII_GUARD_FILTER_URL") and os.environ.get("PII_GUARD_OLLAMA_URL")), reason=LIVE_SUMMARIZE_ENV_REASON)
@pytest.mark.e2e
def test_e2e_clean_file(tmp_path):
    """Full pipeline: real Ollama summarizes a clean file, real OPF confirms no PII."""
    f = tmp_path / "notes.md"
    f.write_text(
        "# Sprint Planning Notes\n\n"
        "Decisions:\n- Deploy new auth service by end of sprint.\n"
        "- Block on database migration until schema review is done.\n\n"
        "Open questions:\n- Which environment gets the first rollout?\n"
    )
    output, code = run_hook_subprocess(make_payload(f"cat {f} # summarize"), timeout=300)

    assert code == 0
    assert output is not None, "Hook produced no output — expected stopReason"
    assert output["continue"] is False
    assert "[LOCAL SUMMARY" in output["stopReason"]
    # Clean file — no placeholders should appear
    assert "[PRIVATE_" not in output["stopReason"]
    assert "[SECRET]" not in output["stopReason"]


@pytest.mark.skipif(not (os.environ.get("PII_GUARD_FILTER_URL") and os.environ.get("PII_GUARD_OLLAMA_URL")), reason=LIVE_SUMMARIZE_ENV_REASON)
@pytest.mark.e2e
def test_e2e_file_with_pii(tmp_path):
    """Full pipeline: real Ollama summarizes a file with PII, real OPF redacts it."""
    f = tmp_path / "contacts.md"
    f.write_text(
        "# Contact List\n\n"
        "Primary contact: Alice Johnson, alice.johnson@example.com, 555-867-5309.\n"
        "Secondary: Bob Smith, bob.smith@example.com.\n"
    )
    output, code = run_hook_subprocess(make_payload(f"cat {f} # summarize"), timeout=300)

    assert code == 0
    assert output is not None
    assert output["continue"] is False
    stop = output["stopReason"]
    # Raw email addresses must not reach the frontier
    assert "alice.johnson@example.com" not in stop
    assert "bob.smith@example.com" not in stop


@pytest.mark.e2e
def test_e2e_passthrough_no_tag(tmp_path):
    """Without # summarize, hook produces no output and exits 0."""
    f = tmp_path / "doc.md"
    f.write_text("Some content.")
    output, code = run_hook_subprocess(make_payload(f"cat {f}"), timeout=10)
    assert code == 0
    assert output is None


# ─── pii_pre_bash_hook skip behavior ──────────────────────────────────────────
# privacy_router is mocked in conftest.py so pii_pre_bash_hook can be imported locally.
import pii_pre_bash_hook as pii_hook  # noqa: E402


@pytest.mark.unit
class TestPiiPreHookSkip:
    """Verify pii_pre_bash_hook.py exits silently for # summarize commands."""

    def _run_main(self, command: str, capsys) -> tuple[str, int]:
        with patch("sys.stdin", io.StringIO(json.dumps(make_payload(command)))):
            code = pii_hook.main()
        return capsys.readouterr().out.strip(), code

    def test_summarize_command_produces_no_output(self, capsys):
        """# summarize → pii hook exits 0 with no output (hands off to summarize hook)."""
        stdout, code = self._run_main("cat bigfile.md # summarize", capsys)
        assert code == 0
        assert stdout == ""

    def test_summarize_uppercase_produces_no_output(self, capsys):
        stdout, code = self._run_main("cat bigfile.md # SUMMARIZE", capsys)
        assert code == 0
        assert stdout == ""

    def test_normal_command_calls_filter(self, capsys):
        """Non-summarize command delegates to the shared pre-bash runner."""
        with patch("pii_pre_bash_hook.handle_pre_bash", return_value={}) as mock_fn:
            stdout, code = self._run_main("cat README.md", capsys)
        assert code == 0
        mock_fn.assert_called_once()

    def test_is_summarize_command_true(self):
        assert pii_hook._is_summarize_command(make_payload("cat file.md # summarize")) is True

    def test_is_summarize_command_false(self):
        assert pii_hook._is_summarize_command(make_payload("cat file.md")) is False

    def test_is_summarize_command_with_spaces(self):
        assert pii_hook._is_summarize_command(make_payload("cat file.md  #  summarize")) is True
