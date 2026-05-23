"""Tests for trusted-root and sensitive-file path classification."""
import pytest
from pii_guard.locations import safe_location_result, is_trusted_read


class TestPrivacyFilterTrustedRoot:
    @pytest.mark.unit
    def test_privacy_filter_project_is_trusted(self):
        """Reads from the privacy-filter project directory must be exempt from scanning."""
        result = safe_location_result("/home/jack/privacy-filter/demo/run.py")
        assert result["is_trusted_root"] is True, (
            "privacy-filter project dir should be a trusted root"
        )
        assert result["should_scan"] is False

    @pytest.mark.unit
    def test_privacy_filter_subdir_is_trusted(self):
        result = safe_location_result("/home/jack/privacy-filter/privacy_router/hook_runner.py")
        assert result["is_trusted_root"] is True
        assert result["should_scan"] is False

    @pytest.mark.unit
    def test_privacy_filter_sensitive_file_still_scanned(self):
        """A .env file inside the project must still be scanned even under trusted root."""
        result = safe_location_result("/home/jack/privacy-filter/.env")
        assert result["should_scan"] is True
