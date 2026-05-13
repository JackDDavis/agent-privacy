"""Unit tests for pii_guard.classifier — risk classification, patterns, CRUD gating."""
import pytest
from pii_guard.classifier import (
    RiskLevel, CRUDClass, classify, classify_crud, max_risk,
    has_ssn, has_address, has_private_key, has_token_like, has_credential_url,
    has_high_risk_spans, has_redactable_pii, has_low_risk_pii, has_real_secrets,
    low_risk_words, is_allow_prefix, strip_allow_prefix,
    is_slash_command, strip_slash_command, is_session_resume,
    is_benign_account_number_span,
)
from pii_guard.locations import is_trusted_read, is_sensitive_file, safe_location_result, extract_path_from_command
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
    def test_pronoun_contraction_name_false_positive_ignored(self):
        text = "iit's truly working, commit and push to a branch in the remote repo"
        data = {"original": text, "spans": [
            {"entity_group": "private_person", "score": 0.9243, "word": "i", "start": 0, "end": 1},
            {"entity_group": "private_person", "score": 0.9871, "word": "it's", "start": 1, "end": 5},
        ]}
        assert not has_low_risk_pii(data)
        assert low_risk_words(data) == []
        assert classify(text, data) == RiskLevel.None_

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
    def test_trusted_privacy_router_mirror(self):
        result = safe_location_result("/home/jack/privacy_router/hook_runner.py")
        assert result["is_trusted_root"] is True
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

    @pytest.mark.unit
    def test_speckit_root_specs_path_is_trusted(self):
        result = safe_location_result("/home/jack/specs/001-pii-guard-rehardening/plan.md")
        assert result["is_trusted_root"] is True
        assert result["should_scan"] is False

    @pytest.mark.unit
    def test_project_specs_path_is_trusted(self):
        result = safe_location_result("/home/jack/CareerMCP/specs/002-legacy-data-migration/spec.md")
        assert result["is_trusted_root"] is True
        assert result["should_scan"] is False

    @pytest.mark.unit
    def test_wsl_unc_specs_path_is_trusted(self):
        result = safe_location_result(r"\\wsl.localhost\Ubuntu\home\jack\specs\001-pii-guard-rehardening\plan.md")
        assert result["is_trusted_root"] is True
        assert result["should_scan"] is False

    @pytest.mark.unit
    def test_wsl_unc_specs_path_is_not_distro_specific(self):
        result = safe_location_result(r"\\wsl.localhost\Debian\home\jack\specs\001-pii-guard-rehardening\plan.md")
        assert result["is_trusted_root"] is True
        assert result["should_scan"] is False

    @pytest.mark.unit
    def test_specify_path_is_trusted(self):
        result = safe_location_result("/home/jack/CareerMCP/.specify/scripts/bash/setup-plan.sh")
        assert result["is_trusted_root"] is True
        assert result["should_scan"] is False

    @pytest.mark.unit
    def test_relative_specs_path_is_trusted(self):
        result = safe_location_result("specs/001-pii-guard-rehardening/spec.md")
        assert result["is_trusted_root"] is True
        assert result["should_scan"] is False

    @pytest.mark.unit
    def test_sensitive_file_under_specs_still_scanned(self):
        result = safe_location_result("/home/jack/specs/001-pii-guard-rehardening/.env")
        assert result["is_trusted_root"] is True
        assert result["is_sensitive_file"] is True
        assert result["should_scan"] is True

    @pytest.mark.unit
    def test_leading_space_span_inside_safe_path(self):
        data = {
            "original": "read /home/jack/.copilot/session-state/session-id/plan.md",
            "safe_path_ranges": [{"start": 5, "end": 60}],
        }
        span = {"entity_group": "private_url", "score": 0.9, "word": " /home/jack", "start": 4, "end": 15}
        assert not has_redactable_pii({"spans": [span], **data})

    @pytest.mark.unit
    def test_secret_span_inside_safe_path_is_not_high_risk(self):
        data = {
            "original": "read /home/jack/.copilot/session-state/196983a7-675b-4bba-862a-5c88588c923c/plan.md",
            "safe_path_ranges": [{"start": 5, "end": 83}],
            "spans": [{
                "entity_group": "secret",
                "score": 0.99,
                "word": "196983a7-675b-4bba-862a-5c88588c923c/plan",
                "start": 39,
                "end": 80,
            }],
        }
        assert not has_high_risk_spans(data)
        assert not has_real_secrets(data)
        assert classify(data["original"], data) == RiskLevel.None_

    @pytest.mark.unit
    def test_secret_span_inside_wsl_unc_trusted_path_is_not_high_risk(self):
        text = (
            r"/speckit-specify  \\wsl.localhost\Ubuntu\home\jack\.copilot"
            r"\session-state\196983a7-675b-4bba-862a-5c88588c923c\plan.md"
        )
        start = text.index("196983a7")
        data = {
            "original": text,
            "safe_path_ranges": [{"start": 0, "end": 16}],
            "spans": [{
                "entity_group": "secret",
                "score": 0.99,
                "word": "196983a7-675b-4bba-862a-5c88588c923",
                "start": start,
                "end": start + 35,
            }],
        }
        assert not has_high_risk_spans(data)
        assert classify(text, data) == RiskLevel.None_

    @pytest.mark.unit
    def test_secret_span_inside_wsl_unc_trusted_path_is_not_distro_specific(self):
        text = (
            r"/speckit-specify  \\wsl.localhost\Debian\home\jack\.copilot"
            r"\session-state\196983a7-675b-4bba-862a-5c88588c923c\plan.md"
        )
        start = text.index("196983a7")
        data = {
            "original": text,
            "safe_path_ranges": [{"start": 0, "end": 16}],
            "spans": [{
                "entity_group": "secret",
                "score": 0.99,
                "word": "196983a7-675b-4bba-862a-5c88588c923",
                "start": start,
                "end": start + 35,
            }],
        }
        assert not has_high_risk_spans(data)
        assert classify(text, data) == RiskLevel.None_

    @pytest.mark.unit
    def test_secret_span_inside_relative_specs_path_is_not_high_risk(self):
        text = r"see specs/001-pii-guard-rehardening/196983a7-675b-4bba-862a-5c88588c923c/spec.md"
        start = text.index("196983a7")
        data = {
            "original": text,
            "spans": [{
                "entity_group": "secret",
                "score": 0.99,
                "word": "196983a7-675b-4bba-862a-5c88588c923",
                "start": start,
                "end": start + 35,
            }],
        }
        assert not has_high_risk_spans(data)
        assert classify(text, data) == RiskLevel.None_


# ── Command path extraction ──────────────────────────────────────────────────

class TestExtractPathFromCommand:
    @pytest.mark.unit
    def test_cat_absolute_path(self):
        assert extract_path_from_command("cat /home/jack/.copilot/settings.json") == "/home/jack/.copilot/settings.json"

    @pytest.mark.unit
    def test_cat_with_flags(self):
        assert extract_path_from_command("cat -n /home/jack/.copilot/settings.json") == "/home/jack/.copilot/settings.json"

    @pytest.mark.unit
    def test_head_command(self):
        assert extract_path_from_command("head -20 /home/jack/agent-tools/pii-guard/pii_guard/client.py") == "/home/jack/agent-tools/pii-guard/pii_guard/client.py"

    @pytest.mark.unit
    def test_pipe_returns_none(self):
        assert extract_path_from_command("cat /home/jack/.copilot/settings.json | grep model") is None

    @pytest.mark.unit
    def test_chain_returns_none(self):
        assert extract_path_from_command("cat /tmp/a && cat /tmp/b") is None

    @pytest.mark.unit
    def test_non_read_command_returns_none(self):
        assert extract_path_from_command("rm /home/jack/.copilot/settings.json") is None

    @pytest.mark.unit
    def test_empty_returns_none(self):
        assert extract_path_from_command("") is None

    @pytest.mark.unit
    def test_relative_path_returns_none(self):
        assert extract_path_from_command("cat settings.json") is None

    @pytest.mark.unit
    def test_trusted_path_should_not_scan(self):
        path = extract_path_from_command("cat /home/jack/.copilot/settings.json")
        assert path is not None
        loc = safe_location_result(path)
        assert not loc["should_scan"]

    @pytest.mark.unit
    def test_sensitive_file_under_trusted_root_should_scan(self):
        path = extract_path_from_command("cat /home/jack/.copilot/.env")
        assert path is not None
        loc = safe_location_result(path)
        assert loc["should_scan"]


# ── Benign account number spans ──────────────────────────────────────────────

class TestBenignAccountNumber:
    @pytest.mark.unit
    def test_uuid_without_hyphens_is_benign(self):
        span = {"entity_group": "account_number", "word": "2cf5e04889854270b6a199166f3b6db4"}
        assert is_benign_account_number_span(span)

    @pytest.mark.unit
    def test_uuid_with_hyphens_is_benign(self):
        span = {"entity_group": "account_number", "word": "2cf5e048-8985-4270-b6a1-99166f3b6db4"}
        assert is_benign_account_number_span(span)

    @pytest.mark.unit
    def test_sha256_prefix_is_benign(self):
        span = {"entity_group": "account_number", "word": "fd3535b21dd03352"}
        assert is_benign_account_number_span(span)

    @pytest.mark.unit
    def test_all_digit_string_is_not_benign(self):
        span = {"entity_group": "account_number", "word": "12345678"}
        assert not is_benign_account_number_span(span)

    @pytest.mark.unit
    def test_short_hex_is_not_benign(self):
        span = {"entity_group": "account_number", "word": "abcd1234"}
        assert not is_benign_account_number_span(span)

    @pytest.mark.unit
    def test_wrong_entity_group_not_benign(self):
        span = {"entity_group": "secret", "word": "2cf5e04889854270b6a199166f3b6db4"}
        assert not is_benign_account_number_span(span)

    @pytest.mark.unit
    def test_uuid_spans_not_high_risk(self):
        data = {"spans": [
            {"entity_group": "account_number", "score": 0.95, "word": "2cf5e04889854270b6a199166f3b6db4", "start": 0, "end": 32},
            {"entity_group": "account_number", "score": 0.90, "word": "fd3535b21dd03352", "start": 50, "end": 66},
        ]}
        assert not has_high_risk_spans(data)

    @pytest.mark.unit
    def test_real_account_number_still_high_risk(self):
        data = {"spans": [
            {"entity_group": "account_number", "score": 0.95, "word": "9876543210", "start": 0, "end": 10},
        ]}
        assert has_high_risk_spans(data)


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


# ── Secrets integration (T015) ───────────────────────────────────────────────

class TestSecretsIntegration:
    def test_secret_in_text_yields_high_risk(self):
        from pii_guard.classifier import classify, RiskLevel
        text = "use this key: AKIAIOSFODNN7EXAMPLE for staging"  # pragma: allowlist secret
        scanners = {}
        result = classify(text, filter_result=None, scanners=scanners)
        assert result == RiskLevel.High
        assert "secrets" in scanners
        findings = scanners["secrets"]["findings"]
        assert any(f["type"] == "AWSKeyDetector" for f in findings)

    def test_clean_text_no_secrets_scanner_entry(self):
        from pii_guard.classifier import classify, RiskLevel
        scanners = {}
        result = classify("hello world", filter_result=None, scanners=scanners)
        assert result == RiskLevel.None_
        assert "secrets" not in scanners

    def test_metadata_command_helper(self):
        from pii_guard.classifier import is_metadata_command
        assert is_metadata_command("git log --oneline") is True
        assert is_metadata_command("rm -rf /tmp/x") is False
