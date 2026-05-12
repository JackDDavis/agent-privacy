"""Remote PII filter client.

Calls the OPF /filter endpoint on jdNorth and returns a normalized result.
"""
from __future__ import annotations

import requests

FILTER_URL = "http://192.168.136.228:8005/filter"
TIMEOUT_FAST = 3      # pre-bash, prompt
TIMEOUT_OUTPUT = 10   # post-tool (output can be larger)
MAX_SCAN_BYTES = 50_000


def filter_text(text: str, timeout: int = TIMEOUT_FAST) -> dict | None:
    """POST text to /filter and return the parsed response, or None on failure."""
    payload = text[:MAX_SCAN_BYTES]
    try:
        resp = requests.post(FILTER_URL, json={"text": payload}, timeout=timeout)
        resp.raise_for_status()
        return resp.json()
    except Exception:
        return None
