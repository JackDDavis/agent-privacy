"""Test helper for the live privacy-filter service contract."""
from __future__ import annotations

import os
import unittest
from typing import Any

import requests

FILTER_URL = os.environ.get(
    "PRIVACY_FILTER_URL",
    "http://192.168.136.228:8005/filter",
)


def filter_text(text: str, *, mask_char: str | None = "[REDACTED]") -> dict[str, Any]:
    payload: dict[str, Any] = {"text": text}
    if mask_char != "[REDACTED]":
        payload["mask_char"] = mask_char

    try:
        response = requests.post(FILTER_URL, json=payload, timeout=10)
    except requests.RequestException as exc:
        raise unittest.SkipTest(f"privacy filter service unavailable at {FILTER_URL}: {exc}") from exc

    response.raise_for_status()
    return response.json()
