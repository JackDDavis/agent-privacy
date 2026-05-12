"""Unit tests for pii_guard.classifier — risk classification, patterns, CRUD gating."""
import pytest
from pii_guard.classifier import (
    RiskLevel, CRUDClass, classify, classify_crud, max_risk,
    has_ssn, has_address, has_private_key, has_token_like, has_credential_url,
    has_high_risk_spans, has_redactable_pii, has_low_risk_pii, has_real_secrets,
    low_risk_words, is_allow_prefix, strip_allow_prefix,
    is_slash_command, strip_slash_command, is_session_resume,
)
from pii_guard.locations import is_trusted_read, is_sensitive_file, safe_location_result
from pii_guard.redaction import safe_redacted, heuristic_redacted, repair_placeholder


# ── Risk precedence ──────────────────────────────────────────────────────────

class TestRiskPrecedence:
    @pytest.mark.unit
    def test_high_beats_medium(self):
        assert max_risk(RiskLevel.High, RiskLevel.Medium) == RiskLevel.High

    @pytest.mark.unit
    def test_high_beats_low(self):
        assert max_risk(RiskLevel.High, RiskLevel.Low) == RiskLevel.High

    @pytest.mark.unit
    def test_medium_beats_low(self):
        assert max_risk(RiskLevel.Medium, RiskLevel.Low) == RiskLevel.Medium

    @pytest.mark.unit
    def test_high_beats_none(self):
        assert max_risk(RiskLevel.High, RiskLevel.None_) == RiskLevel.High

    @pytest.mark.unit
    def test_none_is_lowest(self):
        assert max_risk(RiskLevel.None_, RiskLevel.None_) == RiskLevel.None_

    @pytest.mark.unit
    def test_classify_email_and_private_key_returns_high(self):
        """Given both email (Medium) and private key (High), result is High."""
        text = "Contact me at test@example.com\n-----BEGIN RSA PRIVATE KEY-----"
        result = classify(text)
        assert result == RiskLevel.High


# ── Deterministic pattern detection ──────────────────────────────────────────

class TestDeterministicPatterns:
    @pytest.mark.unit
    def test_ssn_detected(self):
        assert has_ssn("My SSN is 123-45-6789")

    @pytest.mark.unit
    def test_no_ssn(self):
        assert not has_ssn("phone: 555-1234")

    @pytest.mark.unit
    def test_ssn_deterministic_without_model(self):
        """SSN detected even when remote model is unavailable."""
        result = classify("My SSN is 123-45-6789", filter_result=None)
        assert result == RiskLevel.High

    @pytest.mark.unit
    def test_private_key_detected(self):
        assert has_private_key("-----BEGIN RSA PRIVATE KEY-----")

    @pytest.mark.unit
    def test_private_key_ec(self):
        assert has_private_key("-----BEGIN EC PRIVATE KEY-----")

    @pytest.mark.unit
    def test_no_private_key(self):
        assert not has_private_key("-----BEGIN PUBLIC KEY-----")

    @pytest.mark.unit
    def test_token_like_detected(self):
        token = "AbCdEfGhIjKlMnOpQrStUvWxYz123456789012"  # 38-char mixed, not a git SHA
        assert has_token_like(f"token={token}")

    @pytest.mark.unit
    def test_git_sha_excluded_from_token(self):
        sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        assert not has_token_like(sha)

    @pytest.mark.unit
    def test_address_detected(self):
        assert has_address("123 Main Street, Springfield")

    @pytest.mark.unit
    def test_no_address(self):
        assert not has_address("the main function returns 0")

    @pytest.mark.unit
    def test_credential_url_detected(self):
        assert has_credential_url("https://api.example.com/data?token=abc123")

    @pytest.mark.unit
    def test_credential_url_authority(self):
        assert has_credential_url("https://user:password@example.com/path")

    @pytest.mark.unit
    def test_plain_url_passes(self):
        """Plain URL with no credentials is not flagged."""
        result = classify("Visit https://example.com/docs")
        assert result == RiskLevel.None_

    @pytest.mark.unit
    def test_credential_url_escalates_to_high(self):
        result = classify("https://api.example.com/data?token=abc123")
        assert result == RiskLevel.High


# ── Model span helpers ───────────────────────────────────────────────────────

class TestModelSpans:
    @pytest.mark.unit
    def test_high_risk_spans(self):
        data = {"spans": [{"entity_group": "secret", "score": 0.9, "word": "sk-123abc"}]}
        assert has_high_risk_spans(data)

    @pytest.mark.unit
    def test_high_risk_below_threshold(self):
        data = {"spans": [{"entity_group": "secret", "score": 0.5, "word": "maybe"}]}
        assert not has_high_risk_spans(data)

    @pytest.mark.unit
    def test_redactable_pii(self):
        data = {"spans": [{"entity_group": "private_email", "score": 0.9, "word": "test@x.com"}]}
        assert has_redactable_pii(data)

    @pytest.mark.unit
    def test_low_risk_pii(self):
        data = {"spans": [{"entity_group": "private_person", "score": 0.8, "word": "John"}]}
        assert has_low_risk_pii(data)

    @pytest.mark.unit
    def test_git_sha_excluded_from_real_secrets(self):
        sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        data = {"spans": [{"entity_group": "secret", "score": 0.9, "word": sha}]}
        assert not has_real_secrets(data)

    @pytest.mark.unit
    def test_low_risk_words(self):
        data = {"spans": [
            {"entity_group": "private_person", "score": 0.8, "word": "John"},
            {"entity_group": "private_person", "score": 0.8, "word": "Jane"},
        ]}
        words = low_risk_words(data)
        assert "John" in words and "Jane" in words


# ── Classify composition ─────────────────────────────────────────────────────

class TestClassifyComposition:
    @pytest.mark.unit
    def test_clean_text(self):
        assert classify("hello world") == RiskLevel.None_

    @pytest.mark.unit
    def test_ssn_overrides_model_low(self):
        data = {"spans": [{"entity_group": "private_person", "score": 0.8, "word": "John"}]}
        result = classify("John's SSN is 123-45-6789", data)
        assert result == RiskLevel.High

    @pytest.mark.unit
    def test_model_medium_when_no_deterministic_high(self):
        data = {"spans": [{"entity_group": "private_email", "score": 0.9, "word": "a@b.com"}]}
        result = classify("email me at a@b.com", data)
        assert result == RiskLevel.Medium

    @pytest.mark.unit
    def test_model_low_only(self):
        data = {"spans": [{"entity_group": "private_person", "score": 0.8, "word": "Alice"}]}
        result = classify("Ask Alice about the project", data)
        assert result == RiskLevel.Low


# ── Allow prefix ─────────────────────────────────────────────────────────────

class TestAllowPrefix:
    @pytest.mark.unit
    def test_is_allow_prefix(self):
        assert is_allow_prefix("1: proceed with Alice")

    @pytest.mark.unit
    def test_not_allow_prefix(self):
        assert not is_allow_prefix("proceed with Alice")

    @pytest.mark.unit
    def test_strip_allow_prefix(self):
        assert strip_allow_prefix("1: proceed with Alice") == "proceed with Alice"


# ── Slash command ────────────────────────────────────────────────────────────

class TestSlashCommand:
    @pytest.mark.unit
    def test_is_slash_command(self):
        assert is_slash_command("/help")

    @pytest.mark.unit
    def test_not_slash_command(self):
        assert not is_slash_command("not a command")

    @pytest.mark.unit
    def test_strip_slash_command(self):
        assert strip_slash_command("/find some code") == "some code"


# ── Session resume ───────────────────────────────────────────────────────────

class TestSessionResume:
    @pytest.mark.unit
    def test_resume_session(self):
        assert is_session_resume("resume session abc-123")

    @pytest.mark.unit
    def test_codex_resume(self):
        assert is_session_resume("codex resume abc-123")

    @pytest.mark.unit
    def test_case_insensitive(self):
        assert is_session_resume("Resume Session ABC-123")

    @pytest.mark.unit
    def test_not_resume(self):
        assert not is_session_resume("please resume working on the feature")

    @pytest.mark.unit
    def test_empty(self):
        assert not is_session_resume("")


# ── CRUD classification ──────────────────────────────────────────────────────

class TestCRUDClassification:
    @pytest.mark.unit
    def test_prompt_is_read(self):
        assert classify_crud("UserPromptSubmit") == CRUDClass.Read

    @pytest.mark.unit
    def test_copilot_prompt_is_read(self):
        assert classify_crud("userPromptSubmitted") == CRUDClass.Read

    @pytest.mark.unit
    def test_pre_tool_bash_is_execute(self):
        assert classify_crud("PreToolUse", "Bash") == CRUDClass.Execute

    @pytest.mark.unit
    def test_post_tool_bash_is_execute(self):
        assert classify_crud("PostToolUse", "Bash") == CRUDClass.Execute

    @pytest.mark.unit
    def test_post_tool_read_is_read(self):
        assert classify_crud("PostToolUse", "Read") == CRUDClass.Read

    @pytest.mark.unit
    def test_post_tool_edit_is_write(self):
        assert classify_crud("PostToolUse", "Edit") == CRUDClass.Write

    @pytest.mark.unit
    def test_post_tool_write_is_write(self):
        assert classify_crud("PostToolUse", "Write") == CRUDClass.Write

    @pytest.mark.unit
    def test_agent_stop_is_generate(self):
        assert classify_crud("agentStop") == CRUDClass.Generate

    @pytest.mark.unit
    def test_generation_not_scanned(self):
        """Generation events should not trigger PII scanning."""
        crud = classify_crud("agentStop")
        assert crud == CRUDClass.Generate


# ── Safe location ────────────────────────────────────────────────────────────

class TestSafeLocation:
    @pytest.mark.unit
    def test_trusted_codex_config(self):
        result = safe_location_result("/home/jack/.codex/config.toml")
        assert result["is_trusted_root"] is True
        assert result["is_sensitive_file"] is False
        assert result["should_scan"] is False

    @pytest.mark.unit
    def test_trusted_claude_hook(self):
        result = safe_location_result("/home/jack/.claude/hooks/some_hook.py")
        assert result["should_scan"] is False

    @pytest.mark.unit
    def test_sensitive_env_under_trusted(self):
        """Secret file under a trusted root should still be scanned."""
        result = safe_location_result("/home/jack/.codex/.env")
        assert result["is_trusted_root"] is True
        assert result["is_sensitive_file"] is True
        assert result["should_scan"] is True

    @pytest.mark.unit
    def test_sensitive_pem_under_trusted(self):
        result = safe_location_result("/home/jack/agent-tools/server.pem")
        assert result["should_scan"] is True

    @pytest.mark.unit
    def test_untrusted_path(self):
        result = safe_location_result("/home/jack/projects/myapp/config.py")
        assert result["is_trusted_root"] is False
        assert result["should_scan"] is True

    @pytest.mark.unit
    def test_trusted_root_no_traversal(self):
        """Prevent /home/jack/.codex_backup/ from matching /home/jack/.codex/."""
        assert not is_trusted_read("/home/jack/.codex_backup/something")

    @pytest.mark.unit
    def test_sensitive_id_rsa(self):
        assert is_sensitive_file("/home/jack/.codex/id_rsa")

    @pytest.mark.unit
    def test_sensitive_ssh_dir(self):
        assert is_sensitive_file("/home/jack/.ssh/config")

    @pytest.mark.unit
    def test_env_with_suffix(self):
        assert is_sensitive_file("/home/jack/.codex/.env.local")


# ── Redaction ────────────────────────────────────────────────────────────────

class TestRedaction:
    @pytest.mark.unit
    def test_safe_redacted_returns_none_when_unchanged(self):
        data = {"redacted": "hello world"}
        assert safe_redacted(data, "hello world") is None

    @pytest.mark.unit
    def test_safe_redacted_returns_value(self):
        data = {"redacted": "[PRIVATE_EMAIL]"}
        result = safe_redacted(data, "test@example.com")
        assert result == "[PRIVATE_EMAIL]"

    @pytest.mark.unit
    def test_heuristic_replaces_email(self):
        result = heuristic_redacted("contact test@example.com")
        assert "[PRIVATE_EMAIL]" in result
        assert "test@example.com" not in result

    @pytest.mark.unit
    def test_heuristic_replaces_phone(self):
        result = heuristic_redacted("call 555-123-4567")
        assert "[PRIVATE_PHONE]" in result

    @pytest.mark.unit
    def test_repair_placeholder_fixes_corrupted(self):
        result = repair_placeholder("[PRIVATE_PHONE]2")
        assert result == "[PRIVATE_PHONE]"

    @pytest.mark.unit
    def test_repair_placeholder_fixes_prefix(self):
        result = repair_placeholder("2[PRIVATE_EMAIL]")
        assert result == "[PRIVATE_EMAIL]"

    @pytest.mark.unit
    def test_safe_redacted_returns_none_when_missing(self):
        assert safe_redacted({}, "some text") is None

    @pytest.mark.unit
    def test_safe_redacted_truncates_long_text(self):
        data = {"redacted": "x" * 3000}
        result = safe_redacted(data, "original")
        assert result is not None
        assert "...[truncated]" in result
