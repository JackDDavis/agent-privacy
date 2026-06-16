"""Test helper for the live agent-privacy filter service contract."""
from __future__ import annotations

import os
import unittest
from typing import Any

import requests

FILTER_URL = os.environ.get("PII_GUARD_FILTER_URL")


def _filter_url() -> str | None:
    return os.environ.get("PII_GUARD_FILTER_URL")


def filter_text(text: str, *, mask_char: str | None = "[REDACTED]") -> dict[str, Any]:
    payload: dict[str, Any] = {"text": text}
    if mask_char != "[REDACTED]":
        payload["mask_char"] = mask_char

    url = _filter_url()
    if not url:
        raise unittest.SkipTest("PII_GUARD_FILTER_URL is not set; skipping live filter endpoint tests")

    try:
        response = requests.post(url, json=payload, timeout=10)
    except requests.RequestException as exc:
        raise unittest.SkipTest(f"privacy filter service unavailable at {url}: {exc}") from exc

    response.raise_for_status()
    return response.json()
