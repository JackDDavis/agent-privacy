"""
Tests for entity group classification: actionable vs non-sensitive vs high-risk.

These helpers drive the policy engine's core decisions. If they're wrong,
the entire pipeline produces false positives or false negatives.
"""
import unittest

from privacy_router.hook_models import SpanLike
from privacy_router.hook_policy import (
    FilterScanResult,
    _has_actionable_entity,
    _has_high_risk_entity,
)


def _make_scan(spans):
    return FilterScanResult(
        original="text",
        redacted="text",
        spans=spans,
        changed=bool(spans),
        safe_path_ranges=[],
        url_replacements=[],
    )


def _span(entity_group, word="test"):
    return SpanLike(entity_group=entity_group, score=0.99, word=word, start=0, end=4)


class ActionableEntityTests(unittest.TestCase):
    """Tests for _has_actionable_entity."""

    def test_email_is_actionable(self):
        scan = _make_scan([_span("private_email")])
        self.assertTrue(_has_actionable_entity(scan))

    def test_person_is_actionable(self):
        scan = _make_scan([_span("private_person")])
        self.assertTrue(_has_actionable_entity(scan))

    def test_secret_is_actionable(self):
        scan = _make_scan([_span("secret")])
        self.assertTrue(_has_actionable_entity(scan))

    def test_account_number_is_actionable(self):
        scan = _make_scan([_span("account_number")])
        self.assertTrue(_has_actionable_entity(scan))

    def test_date_is_NOT_actionable(self):
        """Dates are non-sensitive — should not trigger action."""
        scan = _make_scan([_span("private_date")])
        self.assertFalse(_has_actionable_entity(scan))

    def test_empty_spans_not_actionable(self):
        scan = _make_scan([])
        self.assertFalse(_has_actionable_entity(scan))

    def test_only_dates_not_actionable(self):
        scan = _make_scan([_span("private_date"), _span("private_date")])
        self.assertFalse(_has_actionable_entity(scan))

    def test_date_and_email_is_actionable(self):
        """Mixed: date + email → actionable (email drives it)."""
        scan = _make_scan([_span("private_date"), _span("private_email")])
        self.assertTrue(_has_actionable_entity(scan))

    def test_none_entity_group_not_actionable(self):
        """Span with None entity group should not be actionable."""
        span = SpanLike(entity_group="", score=0.5, word="", start=0, end=0)
        scan = _make_scan([span])
        self.assertFalse(_has_actionable_entity(scan))


class HighRiskEntityTests(unittest.TestCase):
    """Tests for _has_high_risk_entity."""

    def test_secret_is_high_risk(self):
        scan = _make_scan([_span("secret")])
        self.assertTrue(_has_high_risk_entity(scan))

    def test_account_number_is_high_risk(self):
        scan = _make_scan([_span("account_number")])
        self.assertTrue(_has_high_risk_entity(scan))

    def test_email_is_NOT_high_risk(self):
        scan = _make_scan([_span("private_email")])
        self.assertFalse(_has_high_risk_entity(scan))

    def test_person_is_NOT_high_risk(self):
        scan = _make_scan([_span("private_person")])
        self.assertFalse(_has_high_risk_entity(scan))

    def test_date_is_NOT_high_risk(self):
        scan = _make_scan([_span("private_date")])
        self.assertFalse(_has_high_risk_entity(scan))

    def test_empty_not_high_risk(self):
        scan = _make_scan([])
        self.assertFalse(_has_high_risk_entity(scan))

    def test_mixed_with_secret_is_high_risk(self):
        """Mixed: email + secret → high risk (secret drives it)."""
        scan = _make_scan([_span("private_email"), _span("secret")])
        self.assertTrue(_has_high_risk_entity(scan))

    def test_multiple_low_risk_not_high_risk(self):
        """Multiple low-risk entities don't escalate to high."""
        scan = _make_scan([_span("private_email"), _span("private_person"), _span("private_date")])
        self.assertFalse(_has_high_risk_entity(scan))


if __name__ == "__main__":
    unittest.main()
