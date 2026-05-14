"""
Tests for bounded read policy interaction with other classifications.

Edge cases where commands overlap between:
- BOUNDED_READ_COMMANDS and _METADATA_SINGLE_CMDS
- BOUNDED_READ_COMMANDS and secret search
- Trusted paths with bounded reads
- rg as both bounded read and potential secret search
"""
import unittest
from pathlib import Path
from unittest.mock import patch

from privacy_router.hook_models import (
    HookAction,
    RiskLevel,
    SpanLike,
)
from privacy_router.hook_policy import (
    FilterScanResult,
    classify_bash_policy,
    _is_bounded_read,
    _is_secret_search,
    _is_trusted_command_path,
)


def _make_scan(*, original="sample", redacted="sample", spans=None, changed=False):
    return FilterScanResult(
        original=original,
        redacted=redacted,
        spans=spans or [],
        changed=changed,
        safe_path_ranges=[],
        url_replacements=[],
    )


class BoundedReadPolicyTests(unittest.TestCase):
    """Tests for bounded read classification and policy interactions."""

    # ===== _is_bounded_read =====

    def test_cat_is_bounded_read(self):
        self.assertTrue(_is_bounded_read("cat file.txt"))

    def test_head_is_bounded_read(self):
        self.assertTrue(_is_bounded_read("head -n 10 file.txt"))

    def test_tail_is_bounded_read(self):
        self.assertTrue(_is_bounded_read("tail -f log.txt"))

    def test_sed_is_bounded_read(self):
        self.assertTrue(_is_bounded_read("sed -n '1,10p' file.txt"))

    def test_rg_is_bounded_read(self):
        self.assertTrue(_is_bounded_read("rg pattern src/"))

    def test_find_is_bounded_read(self):
        self.assertTrue(_is_bounded_read("find . -name '*.py'"))

    def test_ls_is_bounded_read(self):
        self.assertTrue(_is_bounded_read("ls -la"))

    def test_stat_is_bounded_read(self):
        self.assertTrue(_is_bounded_read("stat file.txt"))

    def test_echo_is_NOT_bounded_read(self):
        self.assertFalse(_is_bounded_read("echo hello"))

    def test_python_is_NOT_bounded_read(self):
        self.assertFalse(_is_bounded_read("python script.py"))

    def test_curl_is_NOT_bounded_read(self):
        self.assertFalse(_is_bounded_read("curl http://example.com"))

    # ===== BOUNDED READ + LOW RISK =====

    def test_cat_with_email_redacts(self):
        """cat output with email → REDACT (not HANDOFF)."""
        decision = classify_bash_policy(
            command="cat contacts.txt",
            content="Email: john@example.com",
            scan=_make_scan(
                original="Email: john@example.com",
                redacted="Email: [PRIVATE_EMAIL]",
                spans=[SpanLike(entity_group="private_email", score=0.99, word="john@example.com", start=7, end=23)],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.risk_level, RiskLevel.LOW)
        self.assertEqual(decision.matched_policy, "bounded_source_inspection")

    def test_head_with_person_name_redacts(self):
        """head output with person name → REDACT."""
        decision = classify_bash_policy(
            command="head -n 20 report.txt",
            content="Author: Jane Smith",
            scan=_make_scan(
                original="Author: Jane Smith",
                redacted="Author: [PRIVATE_PERSON]",
                spans=[SpanLike(entity_group="private_person", score=0.95, word="Jane Smith", start=8, end=18)],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.risk_level, RiskLevel.LOW)

    # ===== BOUNDED READ + HIGH RISK =====

    def test_cat_with_secret_hands_off(self):
        """cat output with secret → HANDOFF."""
        decision = classify_bash_policy(
            command="cat config.txt",
            content="API_KEY=sk-abc123secret456",
            scan=_make_scan(
                original="API_KEY=sk-abc123secret456",
                redacted="API_KEY=[SECRET]",
                spans=[SpanLike(entity_group="secret", score=0.99, word="sk-abc123secret456", start=8, end=26)],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.HANDOFF)
        self.assertEqual(decision.risk_level, RiskLevel.HIGH)

    def test_cat_with_account_number_hands_off(self):
        """cat output with account number → HANDOFF."""
        decision = classify_bash_policy(
            command="cat billing.txt",
            content="Account: 1234567890",
            scan=_make_scan(
                original="Account: 1234567890",
                redacted="Account: [ACCOUNT_NUMBER]",
                spans=[SpanLike(entity_group="account_number", score=0.98, word="1234567890", start=9, end=19)],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.HANDOFF)
        self.assertEqual(decision.risk_level, RiskLevel.HIGH)

    # ===== BOUNDED READ + MIXED RISK =====

    def test_cat_with_email_and_secret_hands_off(self):
        """cat with both email (LOW) and secret (HIGH) → HANDOFF (high risk wins)."""
        decision = classify_bash_policy(
            command="cat credentials.txt",
            content="email: john@test.com\nkey: sk-abc123",
            scan=_make_scan(
                original="email: john@test.com\nkey: sk-abc123",
                redacted="email: [PRIVATE_EMAIL]\nkey: [SECRET]",
                spans=[
                    SpanLike(entity_group="private_email", score=0.99, word="john@test.com", start=7, end=20),
                    SpanLike(entity_group="secret", score=0.95, word="sk-abc123", start=26, end=35),
                ],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.HANDOFF)
        self.assertEqual(decision.risk_level, RiskLevel.HIGH)

    # ===== RG OVERLAP: BOUNDED READ vs SECRET SEARCH =====

    def test_rg_secret_is_secret_search_not_bounded_read(self):
        """rg searching for 'secret' → secret_search policy takes precedence."""
        decision = classify_bash_policy(
            command="rg secret /path",
            content="line 5: SECRET=value",
            scan=_make_scan(
                original="line 5: SECRET=value",
                redacted="line 5: [SECRET]",
                spans=[SpanLike(entity_group="secret", score=0.99, word="SECRET=value", start=8, end=20)],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.HANDOFF)
        self.assertEqual(decision.matched_policy, "secret_search")

    def test_rg_normal_pattern_with_email_in_output_redacts(self):
        """rg searching for normal pattern but finding email → REDACT (bounded read)."""
        decision = classify_bash_policy(
            command="rg TODO src/",
            content="src/main.py:5: # TODO: email user@example.com about the feature",
            scan=_make_scan(
                original="src/main.py:5: # TODO: email user@example.com about the feature",
                redacted="src/main.py:5: # TODO: email [PRIVATE_EMAIL] about the feature",
                spans=[SpanLike(entity_group="private_email", score=0.97, word="user@example.com", start=29, end=45)],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.REDACT)
        self.assertEqual(decision.matched_policy, "bounded_source_inspection")

    # ===== TRUSTED PATHS =====

    def test_trusted_path_openclaw_workspace(self):
        from privacy_router.hook_policy import TRUSTED_PATH_PREFIXES
        workspace_path = str(Path.home() / ".openclaw" / "workspace" / "test.md")
        self.assertTrue(any(prefix in f"cat {workspace_path}" for prefix in TRUSTED_PATH_PREFIXES))

    def test_trusted_path_codex_skills(self):
        from privacy_router.hook_policy import TRUSTED_PATH_PREFIXES
        skill_path = str(Path.home() / ".codex" / "skills" / "test.md")
        self.assertTrue(any(prefix in f"cat {skill_path}" for prefix in TRUSTED_PATH_PREFIXES))

    def test_trusted_path_allows_with_pii(self):
        """Trusted bounded reads bypass redaction even with PII."""
        from privacy_router.hook_policy import REPO_ROOT
        decision = classify_bash_policy(
            command=f"cat {REPO_ROOT}/docs/example.md",
            content="Contact john@example.com for the API",
            scan=_make_scan(
                original="Contact john@example.com for the API",
                redacted="Contact [PRIVATE_EMAIL] for the API",
                spans=[SpanLike(entity_group="private_email", score=0.99, word="john@example.com", start=8, end=24)],
                changed=True,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)
        self.assertEqual(decision.matched_policy, "trusted_code_read")

    # ===== UNCHANGED OUTPUT =====

    def test_unchanged_bounded_read_allowed(self):
        """Bounded read with no changes → ALLOW."""
        decision = classify_bash_policy(
            command="cat file.txt",
            content="This is clean text with no PII",
            scan=_make_scan(
                original="This is clean text with no PII",
                redacted="This is clean text with no PII",
                changed=False,
            ),
        )
        self.assertEqual(decision.action, HookAction.ALLOW)
        self.assertEqual(decision.matched_policy, "no_sensitive_change")


if __name__ == "__main__":
    unittest.main()
