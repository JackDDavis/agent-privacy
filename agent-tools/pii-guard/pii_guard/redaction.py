"""Redaction helpers: safe redaction, heuristic fallback, and placeholder repair."""
from __future__ import annotations

import re

from pii_guard.classifier import _PHONE_RE, _EMAIL_RE, _URL_RE, _ADDRESS_RE

_PLACEHOLDER_TOKENS = (
    "[PRIVATE_PHONE]", "[PRIVATE_EMAIL]", "[PRIVATE_ADDRESS]",
    "[PRIVATE_URL]", "[PRIVATE_PERSON]", "[PRIVATE_DATE]",
    "[SECRET]", "[ACCOUNT_NUMBER]",
)


def safe_redacted(data: dict, original: str, max_len: int = 2000) -> str | None:
    """Return the redacted text, sanitized and length-limited.

    Returns None if redacted is missing, empty, or identical to the original.
    """
    redacted = data.get("redacted")
    if not isinstance(redacted, str) or not redacted or redacted == original:
        return None
    if _has_corrupted_placeholder(redacted):
        redacted = heuristic_redacted(original)
        if redacted == original:
            return None
    redacted = redacted.replace("\x1b", "")
    if len(redacted) > max_len:
        redacted = redacted[:max_len] + "\n...[truncated]"
    return redacted


def heuristic_redacted(text: str) -> str:
    """Regex fallback redaction for obvious PII patterns the model may miss."""
    redacted = text
    redacted = _PHONE_RE.sub("[PRIVATE_PHONE]", redacted)
    redacted = _EMAIL_RE.sub("[PRIVATE_EMAIL]", redacted)
    redacted = _URL_RE.sub("[PRIVATE_URL]", redacted)
    redacted = _ADDRESS_RE.sub("[PRIVATE_ADDRESS]", redacted)
    return redacted


def repair_placeholder(text: str) -> str:
    """Fix corrupted placeholder joins like '[PRIVATE_PHONE]2'."""
    result = text
    for token in _PLACEHOLDER_TOKENS:
        # Fix token followed by word chars: [PRIVATE_PHONE]2 -> [PRIVATE_PHONE]
        result = re.sub(rf'{re.escape(token)}(\w+)', token, result)
        # Fix word chars followed by token: 2[PRIVATE_PHONE] -> [PRIVATE_PHONE]
        result = re.sub(rf'(\w+){re.escape(token)}', token, result)
    return result


def _has_corrupted_placeholder(text: str) -> bool:
    """Detect malformed placeholder joins like '[PRIVATE_PHONE]2'."""
    return any(
        re.search(rf'{re.escape(token)}\w|\w{re.escape(token)}', text)
        for token in _PLACEHOLDER_TOKENS
    )
