import unittest
from pathlib import Path

_HOME = str(Path.home())

from tests.privacy_service_client import filter_text


class FilterRedactionTests(unittest.TestCase):
    def test_adjacent_email_spans_collapse_to_single_typed_redaction(self):
        resp = filter_text("Reach me at john.doe@example.com")

        self.assertEqual(resp["redacted"], "Reach me at [PRIVATE_EMAIL]")

    def test_multiple_adjacent_name_spans_preserve_sentence_spacing(self):
        resp = filter_text("My name is John Doe.")

        self.assertEqual(resp["redacted"], "My name is [PRIVATE_PERSON].")

    def test_token_is_redacted_as_secret(self):
        resp = filter_text("Token is ABC123")

        self.assertEqual(resp["redacted"], "Token is [SECRET]")

    def test_unix_local_file_path_is_not_redacted_as_url(self):
        text = f"{_HOME}/.claude/skills/example-skill/SKILL.md"
        resp = filter_text(text)

        self.assertEqual(resp["redacted"], text)

    def test_windows_local_file_path_is_not_redacted(self):
        text = r"C:\Users\testuser\SessionArtifacts\note.md"
        resp = filter_text(text)

        self.assertEqual(resp["redacted"], text)

    def test_real_url_is_preserved_for_navigation(self):
        text = "https://example.com/private"
        resp = filter_text(text)

        self.assertEqual(resp["redacted"], text)

    def test_url_token_query_value_is_redacted(self):
        text = "https://example.com/reset?token=abc123XYZ987&email=test@example.com"
        resp = filter_text(text)

        self.assertEqual(
            resp["redacted"],
            "https://example.com/reset?token=%5BREDACTED%5D&email=test%40example.com",
        )

    def test_path_and_email_only_redacts_email(self):
        text = f"Open {_HOME}/project/file.txt and email john.doe@example.com"
        resp = filter_text(text)

        self.assertEqual(
            resp["redacted"],
            f"Open {_HOME}/project/file.txt and email [PRIVATE_EMAIL]",
        )

    def test_path_and_real_url_preserves_path_and_url(self):
        text = f"Open {_HOME}/project/file.txt and https://example.com/private"
        resp = filter_text(text)

        self.assertEqual(resp["redacted"], text)

    def test_private_date_spans_are_ignored(self):
        text = "Document created on 2026-04-27"
        resp = filter_text(text)

        self.assertEqual(resp["redacted"], text)
        self.assertFalse(resp["changed"])
        self.assertEqual(resp["spans"], [])


if __name__ == "__main__":
    unittest.main()
