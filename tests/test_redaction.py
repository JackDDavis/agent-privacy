import unittest
from unittest.mock import patch

from privacy_router import main


class FilterRedactionTests(unittest.TestCase):
    def test_adjacent_email_spans_collapse_to_single_typed_redaction(self):
        fake_results = [
            {
                "entity_group": "private_email",
                "score": 1.0,
                "word": " john.doe@example",
                "start": 11,
                "end": 28,
            },
            {
                "entity_group": "private_email",
                "score": 0.9994,
                "word": ".com",
                "start": 28,
                "end": 32,
            },
        ]
        req = main.FilterRequest(text="Reach me at john.doe@example.com")

        with patch.object(main, "classifier", return_value=fake_results):
            resp = main.filter_text(req)

        self.assertEqual(resp.redacted, "Reach me at [PRIVATE_EMAIL]")

    def test_multiple_adjacent_name_spans_preserve_sentence_spacing(self):
        fake_results = [
            {
                "entity_group": "private_person",
                "score": 1.0,
                "word": " John",
                "start": 10,
                "end": 15,
            },
            {
                "entity_group": "private_person",
                "score": 1.0,
                "word": " Doe",
                "start": 15,
                "end": 19,
            },
        ]
        req = main.FilterRequest(text="My name is John Doe.")

        with patch.object(main, "classifier", return_value=fake_results):
            resp = main.filter_text(req)

        self.assertEqual(resp.redacted, "My name is [PRIVATE_PERSON].")

    def test_unknown_entity_group_falls_back_to_generic_mask(self):
        fake_results = [
            {
                "entity_group": "unknown_secret_type",
                "score": 1.0,
                "word": "ABC123",
                "start": 9,
                "end": 15,
            },
        ]
        req = main.FilterRequest(text="Token is ABC123")

        with patch.object(main, "classifier", return_value=fake_results):
            resp = main.filter_text(req)

        self.assertEqual(resp.redacted, "Token is [REDACTED]")

    def test_unix_local_file_path_is_not_redacted_as_url(self):
        text = "/home/jack/.claude/skills/openclaw-gateway-setup/SKILL.md"
        fake_results = [
            {
                "entity_group": "private_url",
                "score": 0.9476,
                "word": "/home/jack/.claude/skills/openclaw-gateway-setup/SKILL.md",
                "start": 0,
                "end": len(text),
            },
        ]
        req = main.FilterRequest(text=text)

        with patch.object(main, "classifier", return_value=fake_results):
            resp = main.filter_text(req)

        self.assertEqual(resp.redacted, text)

    def test_windows_local_file_path_is_not_redacted(self):
        text = r"C:\Users\jackd\SessionArtifacts\note.md"
        fake_results = [
            {
                "entity_group": "private_person",
                "score": 1.0,
                "word": "jackd",
                "start": 9,
                "end": 14,
            },
        ]
        req = main.FilterRequest(text=text)

        with patch.object(main, "classifier", return_value=fake_results):
            resp = main.filter_text(req)

        self.assertEqual(resp.redacted, text)

    def test_real_url_is_preserved_for_navigation(self):
        text = "https://example.com/private"
        fake_results = [
            {
                "entity_group": "private_url",
                "score": 1.0,
                "word": text,
                "start": 0,
                "end": len(text),
            },
        ]
        req = main.FilterRequest(text=text)

        with patch.object(main, "classifier", return_value=fake_results):
            resp = main.filter_text(req)

        self.assertEqual(resp.redacted, text)

    def test_url_token_query_value_is_redacted(self):
        text = "https://example.com/reset?token=abc123XYZ987&email=test@example.com"
        fake_results = [
            {
                "entity_group": "private_url",
                "score": 1.0,
                "word": text,
                "start": 0,
                "end": len(text),
            },
        ]
        req = main.FilterRequest(text=text)

        with patch.object(main, "classifier", return_value=fake_results):
            resp = main.filter_text(req)

        self.assertEqual(
            resp.redacted,
            "https://example.com/reset?token=%5BREDACTED%5D&email=test%40example.com",
        )

    def test_path_and_email_only_redacts_email(self):
        text = "Open /home/jack/project/file.txt and email john.doe@example.com"
        fake_results = [
            {
                "entity_group": "private_url",
                "score": 0.94,
                "word": "/home/jack/project/file.txt",
                "start": 5,
                "end": 32,
            },
            {
                "entity_group": "private_email",
                "score": 1.0,
                "word": " john.doe@example",
                "start": 42,
                "end": 59,
            },
            {
                "entity_group": "private_email",
                "score": 0.9994,
                "word": ".com",
                "start": 59,
                "end": 63,
            },
        ]
        req = main.FilterRequest(text=text)

        with patch.object(main, "classifier", return_value=fake_results):
            resp = main.filter_text(req)

        self.assertEqual(
            resp.redacted,
            "Open /home/jack/project/file.txt and email [PRIVATE_EMAIL]",
        )

    def test_path_and_real_url_preserves_path_and_url(self):
        text = "See /home/jack/project/file.txt and https://example.com/private"
        fake_results = [
            {
                "entity_group": "private_url",
                "score": 0.94,
                "word": "/home/jack/project/file.txt",
                "start": 4,
                "end": 31,
            },
            {
                "entity_group": "private_url",
                "score": 1.0,
                "word": "https://example.com/private",
                "start": 36,
                "end": 63,
            },
        ]
        req = main.FilterRequest(text=text)

        with patch.object(main, "classifier", return_value=fake_results):
            resp = main.filter_text(req)

        self.assertEqual(
            resp.redacted,
            "See /home/jack/project/file.txt and https://example.com/private",
        )

    def test_private_date_spans_are_ignored(self):
        text = "Document created on 2026-04-27"
        fake_results = [
            {
                "entity_group": "private_date",
                "score": 1.0,
                "word": "2026-04-27",
                "start": 20,
                "end": 30,
            },
        ]
        req = main.FilterRequest(text=text)

        with patch.object(main, "classifier", return_value=fake_results):
            resp = main.filter_text(req)

        self.assertEqual(resp.redacted, text)
        self.assertFalse(resp.changed)
        self.assertEqual(resp.spans, [])


if __name__ == "__main__":
    unittest.main()
