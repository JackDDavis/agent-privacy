"""Tests for pii_guard.secrets."""
from __future__ import annotations

import pytest

from pii_guard.secrets import (
    SecretFinding,
    has_secrets,
    is_metadata_command,
    scan_secrets,
)


# Synthetic credentials below are test fixtures only — not real secrets.
AWS_KEY = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"  # pragma: allowlist secret
GITHUB_TOKEN = "GITHUB_TOKEN=ghp_" + "a" * 36  # pragma: allowlist secret
OPENAI_KEY = "OPENAI_API_KEY=sk-" + "A" * 20 + "T3BlbkFJ" + "B" * 20  # pragma: allowlist secret
PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBALabc\n-----END RSA PRIVATE KEY-----"  # pragma: allowlist secret
JWT = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123def456ghi789"  # pragma: allowlist secret


def _types(findings):
    return {f.type for f in findings}


def test_aws_key_blocks_prompt():
    findings = scan_secrets(AWS_KEY)
    assert findings, "expected at least one finding"
    assert "AWSKeyDetector" in _types(findings)
    # Raw key never present in finding fields
    for f in findings:
        assert "AKIA" not in f.type
        assert "AKIA" not in f.line_hash
    assert has_secrets(AWS_KEY) is True


def test_github_token_redacts_in_output():
    findings = scan_secrets(GITHUB_TOKEN)
    assert findings
    assert "GitHubTokenDetector" in _types(findings)
    assert findings[0].line_hash and len(findings[0].line_hash) == 16
    assert findings[0].line_hash != GITHUB_TOKEN  # never the raw line


def test_openai_key():
    findings = scan_secrets(OPENAI_KEY)
    assert findings
    assert "OpenAIDetector" in _types(findings)


def test_private_key():
    findings = scan_secrets(PRIVATE_KEY)
    assert findings
    assert "PrivateKeyDetector" in _types(findings)


def test_jwt():
    findings = scan_secrets(JWT)
    assert findings
    assert "JwtTokenDetector" in _types(findings)


def test_git_log_does_not_trigger():
    # Metadata commands bypass via is_metadata_command, not via scan_secrets.
    assert is_metadata_command("git log --oneline -20") is True
    assert is_metadata_command("git diff HEAD~1") is True
    assert is_metadata_command("rtk git log") is True
    assert is_metadata_command("ls -la /home/jack") is True
    assert is_metadata_command("find . -name '*.py'") is True
    # Non-metadata
    assert is_metadata_command("rm -rf /tmp/x") is False
    assert is_metadata_command("git push origin main") is False
    assert is_metadata_command("") is False


def test_empty_input_returns_empty():
    assert scan_secrets("") == []
    assert scan_secrets("   \n  \n") == []
    assert has_secrets("") is False


def test_clean_text_no_findings():
    assert scan_secrets("hello world, this is a normal sentence.") == []
    assert has_secrets("hello world") is False
