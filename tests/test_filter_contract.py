import unittest
from unittest.mock import patch

from privacy_router import main


class FilterContractTests(unittest.TestCase):
    def test_filter_response_includes_changed_and_url_metadata(self):
        text = "Visit https://example.com/reset?token=abc123"
        fake_results = [
            {
                "entity_group": "private_url",
                "score": 1.0,
                "word": text,
                "start": 6,
                "end": len(text) + 6,
            }
        ]
        req = main.FilterRequest(text=f"Open {text}")

        with patch.object(main, "classifier", return_value=fake_results):
            resp = main.filter_text(req)

        self.assertTrue(resp.changed)
        self.assertEqual(len(resp.url_replacements), 1)
        self.assertEqual(resp.url_replacements[0].replacement, "https://example.com/reset?token=%5BREDACTED%5D")
        self.assertEqual(resp.safe_path_ranges, [])


if __name__ == "__main__":
    unittest.main()
