"""Remote PII filter client.

Calls the configured OPF /filter endpoint and returns a normalized result.
"""
from __future__ import annotations

import os
from pathlib import Path

import requests

TIMEOUT_FAST = 3      # pre-bash, prompt
TIMEOUT_OUTPUT = 10   # post-tool (output can be larger)
MAX_SCAN_BYTES = 50_000

# Candidate .env locations (checked once on first call).
_ENV_SEARCH_PATHS = [
    Path(os.environ.get("PRIVACY_FILTER_REPO", "")) / ".env",
    Path.home() / "privacy-filter" / ".env",
]

_dotenv_loaded = False


def _load_dotenv_once() -> None:
    """Best-effort load of the repo .env when env vars are missing.

    Only simple KEY=VALUE lines are supported (no quoting, no export prefix,
    no interpolation).  Existing env vars are never overwritten.
    """
    global _dotenv_loaded
    if _dotenv_loaded:
        return
    _dotenv_loaded = True
    for candidate in _ENV_SEARCH_PATHS:
        try:
            if not candidate.is_file():
                continue
            for line in candidate.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip()
                if key and key not in os.environ:
                    os.environ[key] = value
            break  # stop after first file found
        except Exception:
            continue


def _filter_url() -> str | None:
    url = os.environ.get("PII_GUARD_FILTER_URL")
    if url:
        return url
    _load_dotenv_once()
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
