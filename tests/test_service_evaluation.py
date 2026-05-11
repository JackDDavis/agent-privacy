import unittest
from unittest.mock import patch

from privacy_router import main


class FilterServiceEvaluationTests(unittest.TestCase):
    def test_url_credentials_are_redacted_while_host_and_path_survive(self):
        url = "https://alice:supersecret@example.com/reset?token=abc123"
        req = main.FilterRequest(text=f"Fetch {url}")

        with patch.object(
            main,
            "classifier",
            return_value=[
                {
                    "entity_group": "private_url",
                    "score": 1.0,
                    "word": url,
                    "start": 6,
                    "end": 6 + len(url),
                }
            ],
        ):
            resp = main.filter_text(req)

        self.assertEqual(
            resp.redacted,
            "Fetch https://[REDACTED]@example.com/reset?token=%5BREDACTED%5D",
        )

    @unittest.expectedFailure
    def test_url_email_query_values_should_not_bypass_redaction(self):
        url = "https://example.com/reset?email=john.doe@example.com"
        email = "john.doe@example.com"
        text = f"Open {url}"
        req = main.FilterRequest(text=text)

        with patch.object(
            main,
            "classifier",
            return_value=[
                {
                    "entity_group": "private_email",
                    "score": 1.0,
                    "word": email,
                    "start": text.index(email),
                    "end": text.index(email) + len(email),
                }
            ],
        ):
            resp = main.filter_text(req)

        self.assertNotIn(email, resp.redacted)
        self.assertIn("[REDACTED]", resp.redacted)

    @unittest.expectedFailure
    def test_url_fragment_tokens_should_not_bypass_redaction(self):
        url = "https://example.com/callback#access_token=abc123"
        secret = "abc123"
        req = main.FilterRequest(text=url)

        with patch.object(
            main,
            "classifier",
            return_value=[
                {
                    "entity_group": "secret",
                    "score": 1.0,
                    "word": secret,
                    "start": url.index(secret),
                    "end": url.index(secret) + len(secret),
                }
            ],
        ):
            resp = main.filter_text(req)

        self.assertNotIn(secret, resp.redacted)
        self.assertIn("[REDACTED]", resp.redacted)

    @unittest.expectedFailure
    def test_email_embedded_in_local_path_should_not_bypass_redaction(self):
        text = "/home/jack/john.doe@example.com/notes.txt"
        email = "john.doe@example.com"
        req = main.FilterRequest(text=text)

        with patch.object(
            main,
            "classifier",
            return_value=[
                {
                    "entity_group": "private_email",
                    "score": 1.0,
                    "word": email,
                    "start": text.index(email),
                    "end": text.index(email) + len(email),
                }
            ],
        ):
            resp = main.filter_text(req)

        self.assertNotIn(email, resp.redacted)
        self.assertIn("[REDACTED]", resp.redacted)

    @unittest.expectedFailure
    def test_null_mask_char_should_fall_back_to_default_placeholder(self):
        url = "https://example.com/reset?token=abc123"
        req = main.FilterRequest(text=url, mask_char=None)

        with patch.object(main, "classifier", return_value=[]):
            resp = main.filter_text(req)

        self.assertEqual(resp.redacted, "https://example.com/reset?token=%5BREDACTED%5D")


if __name__ == "__main__":
    unittest.main()
