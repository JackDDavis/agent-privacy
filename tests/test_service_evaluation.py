import unittest
from pathlib import Path

_HOME = str(Path.home())

from tests.privacy_service_client import filter_text


class FilterServiceEvaluationTests(unittest.TestCase):
    def test_url_credentials_are_redacted_while_host_and_path_survive(self):
        url = "https://alice:supersecret@example.com/reset?token=abc123"
        resp = filter_text(f"Fetch {url}")

        self.assertEqual(
            resp["redacted"],
            "Fetch https://[REDACTED]@example.com/reset?token=%5BREDACTED%5D",
        )

    @unittest.expectedFailure
    def test_url_email_query_values_should_not_bypass_redaction(self):
        url = "https://example.com/reset?email=john.doe@example.com"
        email = "john.doe@example.com"
        text = f"Open {url}"
        resp = filter_text(text)

        self.assertNotIn(email, resp["redacted"])
        self.assertIn("[REDACTED]", resp["redacted"])

    @unittest.expectedFailure
    def test_url_fragment_tokens_should_not_bypass_redaction(self):
        url = "https://example.com/callback#access_token=abc123"
        secret = "abc123"
        resp = filter_text(url)

        self.assertNotIn(secret, resp["redacted"])
        self.assertIn("[REDACTED]", resp["redacted"])

    @unittest.expectedFailure
    def test_email_embedded_in_local_path_should_not_bypass_redaction(self):
        text = f"{_HOME}/john.doe@example.com/notes.txt"
        email = "john.doe@example.com"
        resp = filter_text(text)

        self.assertNotIn(email, resp["redacted"])
        self.assertIn("[REDACTED]", resp["redacted"])

    @unittest.expectedFailure
    def test_null_mask_char_should_fall_back_to_default_placeholder(self):
        url = "https://example.com/reset?token=abc123"
        resp = filter_text(url, mask_char=None)

        self.assertEqual(resp["redacted"], "https://example.com/reset?token=%5BREDACTED%5D")


if __name__ == "__main__":
    unittest.main()
