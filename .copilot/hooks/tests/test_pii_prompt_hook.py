"""Tests for Copilot CLI PII hooks.

The prompt hook is the primary interception path: it returns `handled` +
`responseContent` to short-circuit the agent loop before normal model work.
The preToolUse hook is retained as backup for any tool call that occurs after a
PII prompt has already been flagged.

Run all:
    pytest tests/test_pii_prompt_hook.py -v

Unit only (no network):
    pytest tests/test_pii_prompt_hook.py -v -m unit

Integration (requires live /filter service endpoint):
    pytest tests/test_pii_prompt_hook.py -v -m integration
"""
import io
import json
import os
import sys
import tempfile
from pathlib import Path

_HOME = str(Path.home())
from unittest.mock import patch

import pytest

HOOKS_DIR = Path(__file__).parent.parent
sys.path.insert(0, str(HOOKS_DIR))
import pii_prompt_hook as prompt_hook  # noqa: E402
import pii_pre_tool_hook as pre_tool_hook  # noqa: E402

_PENDING_DIR = Path(tempfile.gettempdir()) / "copilot_pii_pending"
_FLAG = _PENDING_DIR / "pii_finding.json"
LIVE_FILTER_ENV_REASON = "requires PII_GUARD_FILTER_URL"

# ─── Helpers ──────────────────────────────────────────────────────────────────

def make_payload(prompt: str) -> dict:
    return {"prompt": prompt}


def run_prompt_hook(payload: dict, capsys) -> tuple[dict | None, int]:
    """Run the prompt hook and capture its optional handled response JSON."""
    with patch("sys.stdin", io.StringIO(json.dumps(payload))):
        code = prompt_hook.main()
    out = capsys.readouterr().out.strip()
    return (json.loads(out) if out else None, code)


def run_pre_tool_hook(capsys) -> tuple[dict | None, int]:
    """Run the preToolUse hook — it reads the flag and may print deny JSON."""
    with patch("sys.stdin", io.StringIO(json.dumps({"toolName": "bash", "toolArgs": "{}"}))):
        code = pre_tool_hook.main()
    out = capsys.readouterr().out.strip()
    return (json.loads(out) if out else None, code)


def run_relay(prompt: str, capsys) -> tuple[dict | None, int]:
    """Run prompt hook, then preToolUse to simulate fallback tool gating."""
    run_prompt_hook(make_payload(prompt), capsys)
    return run_pre_tool_hook(capsys)


def clear_flag():
    _FLAG.unlink(missing_ok=True)


def read_flag() -> dict | None:
    if _FLAG.exists():
        return json.loads(_FLAG.read_text())
    return None


def phone_span(score: float = 0.97) -> dict:
    return {"entity_group": "private_phone", "score": score, "word": "415-743-9897", "start": 0, "end": 12}


def secret_span(score: float = 0.99) -> dict:
    return {"entity_group": "secret", "score": score, "word": "ghp_abc123", "start": 0, "end": 10}


def account_span(score: float = 0.99) -> dict:
    return {"entity_group": "account_number", "score": score, "word": "4111111111111111", "start": 0, "end": 16}


@pytest.fixture(autouse=True)
def clean_flag_file():
    clear_flag()
    yield
    clear_flag()


# ─── Unit tests ───────────────────────────────────────────────────────────────

@pytest.mark.unit
def test_passthrough_clean_prompt(capsys):
    """Clean prompts pass through with no handled response and no flag."""
    with patch("pii_prompt_hook.filter_text", return_value={"changed": False, "spans": []}):
        output, code = run_prompt_hook(make_payload("What is the capital of France?"), capsys)
    assert code == 0
    assert output is None
    assert read_flag() is None


@pytest.mark.unit
def test_passthrough_empty_prompt(capsys):
    """Empty prompt passes through without calling filter."""
    with patch("pii_prompt_hook.filter_text") as mock_filter:
        output, code = run_prompt_hook(make_payload(""), capsys)
    assert code == 0
    assert output is None
    mock_filter.assert_not_called()


@pytest.mark.unit
def test_passthrough_filter_unreachable(capsys):
    """If /filter is down, the prompt fails closed with no raw prompt echo."""
    with patch("pii_prompt_hook.filter_text", return_value=None):
        output, code = run_prompt_hook(make_payload("415-743-9897 is the number"), capsys)
    assert code == 0
    assert output is not None
    assert output["handled"] is True
    assert "filter unavailable" in output["responseContent"]
    assert "415-743-9897" not in output["responseContent"]


@pytest.mark.unit
def test_phone_number_denied_with_redacted_version(capsys):
    """Phone number detected → prompt hook handles immediately with redacted version."""
    prompt = "415-743-9897 is the number"
    redacted = "[PRIVATE_PHONE] is the number"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": redacted, "changed": True,
        "spans": [phone_span()],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is not None
    assert output["handled"] is True
    assert output["handledBy"] == "pii-guard"
    assert "[PII GUARD]" in output["responseContent"]
    assert redacted in output["responseContent"]
    assert "415-743-9897" not in output["responseContent"]


@pytest.mark.unit
def test_email_denied_with_redacted_version(capsys):
    """Email address detected → handled, redacted version shown."""
    prompt = "reach me at jack@example.com anytime"
    redacted = "reach me at [PRIVATE_EMAIL] anytime"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": redacted, "changed": True,
        "spans": [{"entity_group": "private_email", "score": 0.95, "word": "jack@example.com", "start": 12, "end": 28}],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output["handled"] is True
    assert redacted in output["responseContent"]
    assert "jack@example.com" not in output["responseContent"]


@pytest.mark.unit
def test_secret_denied_without_redacted_content(capsys):
    """Secret detected → generic handled message, no redacted text shown."""
    prompt = "my token is ghp_abc123"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": "[SECRET]", "changed": True,
        "spans": [secret_span()],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output["handled"] is True
    assert "secret or account number" in output["responseContent"]
    assert "[SECRET]" not in output["responseContent"]
    assert "ghp_abc123" not in output["responseContent"]


@pytest.mark.unit
def test_account_number_denied(capsys):
    """Account number detected → generic handled response."""
    prompt = "card 4111111111111111 was flagged"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": "card [ACCOUNT_NUMBER] was flagged", "changed": True,
        "spans": [account_span()],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output["handled"] is True
    assert "secret or account number" in output["responseContent"]
    assert "4111111111111111" not in output["responseContent"]


@pytest.mark.unit
def test_secret_wins_over_phone_in_mixed_prompt(capsys):
    """When both a secret and phone are present, high-risk path takes priority."""
    prompt = "token ghp_abc123 call 415-743-9897"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": "token [SECRET] call [PRIVATE_PHONE]", "changed": True,
        "spans": [secret_span(), phone_span()],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert output["handled"] is True
    assert "secret or account number" in output["responseContent"]
    assert "[PRIVATE_PHONE]" not in output["responseContent"]


@pytest.mark.unit
def test_github_owner_repo_secret_span_passes_through(capsys):
    """GitHub owner/repo identifiers are project context, not secrets."""
    prompt = "repo is example-org/privacy-filter"
    with patch("pii_prompt_hook.filter_text", return_value={
        "original": prompt,
        "redacted": "repo is [SECRET]",
        "changed": True,
        "spans": [
            {
                "entity_group": "secret",
                "score": 0.95,
                "word": " example-org/privacy-filter",
                "start": 7,
                "end": 33,
            }
        ],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is None


@pytest.mark.unit
def test_split_github_owner_repo_secret_spans_pass_through(capsys):
    """Split secret spans inside one GitHub repo identifier are ignored."""
    prompt = "github repo is example-org/privacy-filter"
    with patch("pii_prompt_hook.filter_text", return_value={
        "original": prompt,
        "redacted": "github repo is [SECRET]",
        "changed": True,
        "spans": [
            {
                "entity_group": "secret",
                "score": 0.95,
                "word": " example-org/privacy",
                "start": 14,
                "end": 33,
            },
            {
                "entity_group": "secret",
                "score": 0.86,
                "word": "-filter",
                "start": 33,
                "end": 40,
            },
        ],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is None


@pytest.mark.unit
def test_github_url_private_url_span_passes_through(capsys):
    """GitHub repo URLs are project context, not private URLs."""
    prompt = "https://github.com/example-org/privacy-filter"
    with patch("pii_prompt_hook.filter_text", return_value={
        "original": prompt,
        "redacted": "[PRIVATE_URL]",
        "changed": True,
        "spans": [
            {
                "entity_group": "private_url",
                "score": 0.99,
                "word": prompt,
                "start": 0,
                "end": len(prompt),
            }
        ],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is None


@pytest.mark.unit
def test_public_url_private_url_span_passes_through(capsys):
    """Public websites are navigation context, not PII."""
    prompt = "read https://example.com/docs"
    with patch("pii_prompt_hook.filter_text", return_value={
        "original": prompt,
        "redacted": "read [PRIVATE_URL]",
        "changed": True,
        "spans": [
            {
                "entity_group": "private_url",
                "score": 0.99,
                "word": " https://example.com/docs",
                "start": 4,
                "end": len(prompt),
            }
        ],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is None


@pytest.mark.unit
def test_bare_public_url_private_url_span_passes_through(capsys):
    """Bare public website references are navigation context."""
    prompt = "read docs.github.com/en/actions"
    with patch("pii_prompt_hook.filter_text", return_value={
        "original": prompt,
        "redacted": "read [PRIVATE_URL]",
        "changed": True,
        "spans": [
            {
                "entity_group": "private_url",
                "score": 0.99,
                "word": " docs.github.com/en/actions",
                "start": 4,
                "end": len(prompt),
            }
        ],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is None


@pytest.mark.unit
def test_token_bearing_url_still_blocks(capsys):
    """URLs carrying token-like query parameters remain sensitive."""
    prompt = "read https://example.com/reset?access_token=abc123"
    with patch("pii_prompt_hook.filter_text", return_value={
        "original": prompt,
        "redacted": "read https://example.com/reset?access_token=%5BREDACTED%5D",
        "changed": True,
        "spans": [
            {
                "entity_group": "private_url",
                "score": 0.99,
                "word": " https://example.com/reset?access_token=abc123",
                "start": 4,
                "end": len(prompt),
            }
        ],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output["handled"] is True
    assert "[PII GUARD]" in output["responseContent"]


@pytest.mark.unit
def test_phone_low_score_passes_through(capsys):
    """Phone span below score threshold (< 0.7) passes through."""
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": "[PRIVATE_PHONE] is the number", "changed": True,
        "spans": [{"entity_group": "private_phone", "score": 0.5, "word": "415-743-9897", "start": 0, "end": 12}],
    }):
        output, code = run_prompt_hook(make_payload("415-743-9897 is the number"), capsys)

    assert code == 0
    assert output is None


@pytest.mark.unit
def test_address_regex_fallback_handles_model_miss(capsys):
    """Street addresses are blocked even when the model returns no spans."""
    prompt = "124 maple st detroit is his number"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": prompt,
        "changed": False,
        "spans": [],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output["handled"] is True
    assert "[PRIVATE_ADDRESS]" in output["responseContent"]
    assert "124 maple st detroit" not in output["responseContent"].lower()


@pytest.mark.unit
def test_address_regex_fallback_handles_city_state(capsys):
    """Address fallback catches suffix + city/state patterns."""
    prompt = "13 sickle ln, washington, dc"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": prompt,
        "changed": False,
        "spans": [],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output["handled"] is True
    assert "[PRIVATE_ADDRESS]" in output["responseContent"]


@pytest.mark.unit
def test_windows_drive_reference_private_address_span_passes_through(capsys):
    """Windows drive references are filesystem locations, not street addresses."""
    prompt = "the default location is in OneDrive on the mounted C drive"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": "the default location is in OneDrive on the mounted [PRIVATE_ADDRESS]",
        "changed": True,
        "spans": [
            {
                "entity_group": "private_address",
                "score": 0.99,
                "word": " C drive",
                "start": 53,
                "end": 61,
            }
        ],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is None


@pytest.mark.unit
def test_split_windows_drive_private_address_spans_pass_through(capsys):
    """Split address spans inside a Windows drive phrase should pass through."""
    prompt = "the default location is in OneDrive on the mounted C drive"
    with patch("pii_prompt_hook.filter_text", return_value={
        "original": prompt,
        "redacted": "the default location is in OneDrive on the mounted [PRIVATE_ADDRESS]",
        "changed": True,
        "spans": [
            {
                "entity_group": "private_address",
                "score": 0.89,
                "word": " C",
                "start": 50,
                "end": 52,
            },
            {
                "entity_group": "private_address",
                "score": 0.95,
                "word": " drive",
                "start": 52,
                "end": 58,
            },
        ],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is None


@pytest.mark.unit
def test_windows_path_private_address_span_passes_through(capsys):
    """Windows paths are navigational context, not private addresses."""
    prompt = r"look under C:\Users\testuser\OneDrive"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": "look under [PRIVATE_ADDRESS]",
        "changed": True,
        "spans": [
            {
                "entity_group": "private_address",
                "score": 0.92,
                "word": r"C:\Users\testuser\OneDrive",
                "start": 11,
                "end": 37,
            }
        ],
        "safe_path_ranges": [{"start": 11, "end": 37}],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is None


@pytest.mark.unit
def test_name_spans_inside_windows_path_pass_through(capsys):
    """Path segments that look like names should not block navigation prompts."""
    prompt = r"look under C:\Users\testuser\OneDrive"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": prompt,
        "changed": False,
        "spans": [
            {
                "entity_group": "private_person",
                "score": 0.99,
                "word": "jack",
                "start": 20,
                "end": 24,
            },
            {
                "entity_group": "private_person",
                "score": 0.99,
                "word": "d",
                "start": 24,
                "end": 25,
            },
        ],
        "safe_path_ranges": [{"start": 11, "end": 34}],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is None


@pytest.mark.unit
def test_redacted_missing_shows_generic_message(capsys):
    """If filter detects phone but returns no redacted field, generic message shown."""
    with patch("pii_prompt_hook.filter_text", return_value={
        "changed": True,
        "spans": [phone_span()],
    }):
        output, code = run_prompt_hook(make_payload("415-743-9897 is the number"), capsys)

    assert code == 0
    assert output["handled"] is True
    assert "[PII GUARD]" in output["responseContent"]
    assert "415-743-9897" not in output["responseContent"]


@pytest.mark.unit
def test_redacted_identical_to_original_shows_generic_message(capsys):
    """If redacted == original (filter changed nothing), generic message shown."""
    prompt = "415-743-9897 is the number"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": prompt,
        "changed": True,
        "spans": [phone_span()],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output["handled"] is True
    assert "415-743-9897" not in output["responseContent"]


@pytest.mark.unit
def test_long_redacted_text_is_truncated(capsys):
    """Very long redacted prompts are truncated to 2000 chars."""
    long_prompt = "call 415-743-9897 " + "x" * 5000
    long_redacted = "[PRIVATE_PHONE] " + "x" * 5000
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": long_redacted, "changed": True,
        "spans": [phone_span()],
    }):
        output, code = run_prompt_hook(make_payload(long_prompt), capsys)

    assert output["handled"] is True
    assert len(output["responseContent"]) < 3000
    assert "[truncated]" in output["responseContent"]


@pytest.mark.unit
def test_corrupted_phone_placeholder_uses_regex_fallback(capsys):
    """Malformed service redaction like '[PRIVATE_PHONE]5' is repaired."""
    prompt = "phone number is 425-245-2345"
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": "phone number is [PRIVATE_PHONE]5",
        "changed": True,
        "spans": [phone_span()],
    }):
        output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output["handled"] is True
    assert "425-245-2345" not in output["responseContent"]
    assert "[PRIVATE_PHONE]5" not in output["responseContent"]
    assert "phone number is [PRIVATE_PHONE]" in output["responseContent"]


@pytest.mark.unit
def test_flag_consumed_after_first_tool(capsys):
    """Flag file is deleted after first preToolUse read — subsequent tools pass through."""
    with patch("pii_prompt_hook.filter_text", return_value={
        "redacted": "[PRIVATE_PHONE]", "changed": True,
        "spans": [phone_span()],
    }):
        prompt_output, _ = run_prompt_hook(make_payload("415-743-9897"), capsys)
    assert prompt_output["handled"] is True

    # First tool call — should deny
    output1, _ = run_pre_tool_hook(capsys)
    assert output1 is not None
    assert output1["permissionDecision"] == "deny"

    # Second tool call — flag consumed, should allow
    output2, _ = run_pre_tool_hook(capsys)
    assert output2 is None


@pytest.mark.unit
def test_allow_prefix_bypasses_scan(capsys):
    """Prompt prefixed with '1:' skips PII scan entirely."""
    with patch("pii_prompt_hook.filter_text") as mock_filter:
        output, code = run_prompt_hook(make_payload("1: John Smith needs a refund"), capsys)

    assert code == 0
    assert output is None
    mock_filter.assert_not_called()


@pytest.mark.unit
def test_low_risk_name_allowed_on_copilot(capsys):
    """Name detected → allowed on Copilot (Low risk is non-blocking per contracts.py)."""
    with patch("pii_prompt_hook.filter_text", return_value={
        "changed": False, "spans": [
            {"entity_group": "private_person", "score": 0.92, "word": "John", "start": 0, "end": 4},
        ],
    }):
        output, code = run_prompt_hook(make_payload("John needs a refund"), capsys)

    assert code == 0
    assert output is None  # Low risk is non-blocking on Copilot


# ─── Integration tests (real /filter endpoint) ────────────────────────────────

@pytest.mark.skipif(not os.environ.get("PII_GUARD_FILTER_URL"), reason=LIVE_FILTER_ENV_REASON)
@pytest.mark.integration
def test_integration_phone_denied_real_filter(capsys):
    """Real OPF service detects the phone and prompt hook handles it directly."""
    prompt = "415-743-9897 is the number"
    output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is not None
    assert output["handled"] is True
    assert "[PRIVATE_PHONE]" in output["responseContent"]
    assert "415-743-9897" not in output["responseContent"]


@pytest.mark.skipif(not os.environ.get("PII_GUARD_FILTER_URL"), reason=LIVE_FILTER_ENV_REASON)
@pytest.mark.integration
def test_integration_clean_prompt_passes_through(capsys):
    """Clean prompt passes through with real /filter."""
    prompt = "What is the best way to structure a Python project?"
    output, code = run_prompt_hook(make_payload(prompt), capsys)

    assert code == 0
    assert output is None
