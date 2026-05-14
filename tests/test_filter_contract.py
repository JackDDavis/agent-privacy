import unittest

from tests.privacy_service_client import filter_text


class FilterContractTests(unittest.TestCase):
    def test_filter_response_includes_changed_and_url_metadata(self):
        text = "Visit https://example.com/reset?token=abc123"
        resp = filter_text(f"Open {text}")

        self.assertTrue(resp["changed"])
        self.assertEqual(len(resp["url_replacements"]), 1)
        self.assertEqual(
            resp["url_replacements"][0]["replacement"],
            "https://example.com/reset?token=%5BREDACTED%5D",
        )
        self.assertEqual(resp["safe_path_ranges"], [])


if __name__ == "__main__":
    unittest.main()
