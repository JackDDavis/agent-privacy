"""Remote PII filter client.

Calls the configured OPF /filter endpoint and returns a normalized result.
"""
from __future__ import annotations

import os

import requests

FILTER_URL = os.environ.get("PII_GUARD_FILTER_URL")
TIMEOUT_FAST = 3      # pre-bash, prompt
TIMEOUT_OUTPUT = 10   # post-tool (output can be larger)
MAX_SCAN_BYTES = 50_000


def _filter_url() -> str | None:
    return os.environ.get("PII_GUARD_FILTER_URL")


def filter_text(text: str, timeout: int = TIMEOUT_FAST) -> dict | None:
    """POST text to /filter and return the parsed response, or None on failure."""
    url = _filter_url()
    if not url:
        return None
    payload = text[:MAX_SCAN_BYTES]
    try:
        resp = requests.post(url, json={"text": payload}, timeout=timeout)
        resp.raise_for_status()
        return resp.json()
    except Exception:
        return None
