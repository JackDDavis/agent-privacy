"""Risk classification, deterministic pattern detection, and CRUD gating.

Composes model spans with deterministic regex patterns to produce a final
RiskLevel. High always beats Medium beats Low beats None.
"""
from __future__ import annotations

import enum
from pathlib import Path
import re

from pii_guard.locations import safe_location_result
from pii_guard.secrets import has_secrets, is_metadata_command, scan_secrets

# ── Risk levels ───────────────────────────────────────────────────────────────

class RiskLevel(enum.Enum):
    High = "High"
    Medium = "Medium"
    Low = "Low"
    None_ = "None"

    def __gt__(self, other: RiskLevel) -> bool:
        return _RISK_ORDER[self] > _RISK_ORDER[other]

    def __ge__(self, other: RiskLevel) -> bool:
        return _RISK_ORDER[self] >= _RISK_ORDER[other]

_RISK_ORDER = {RiskLevel.None_: 0, RiskLevel.Low: 1, RiskLevel.Medium: 2, RiskLevel.High: 3}


def max_risk(*levels: RiskLevel) -> RiskLevel:
    """Return the highest risk level from the given levels."""
    return max(levels, key=lambda l: _RISK_ORDER[l])


# ── CRUD classification ──────────────────────────────────────────────────────

class CRUDClass(enum.Enum):
    Read = "Read"
    Write = "Write"
    Execute = "Execute"
    Generate = "Generate"


def classify_crud(hook_event: str, tool_name: str | None = None) -> CRUDClass:
    """Classify a hook event into a CRUD category.

    hook_event: The event name from the agent runtime (e.g. 'UserPromptSubmit',
                'PreToolUse', 'PostToolUse', 'agentStop', 'userPromptSubmitted').
    tool_name:  The tool being invoked (e.g. 'Bash', 'Read', 'Edit', 'Write', 'bash').
    """
    event_lower = (hook_event or "").lower().replace(" ", "")
    tool_lower = (tool_name or "").lower()

    # Prompt submissions are read (user input ingress)
    if "promptsubmit" in event_lower or "promptsubmitted" in event_lower:
        return CRUDClass.Read

    # Agent stop / session end is generation
    if "agentstop" in event_lower or "sessionend" in event_lower:
        return CRUDClass.Generate

    # Pre-tool use
    if "pretooluse" in event_lower:
        if tool_lower in ("bash", "shell", "terminal"):
            return CRUDClass.Execute
        return CRUDClass.Read

    # Post-tool use: depends on tool type
    if "posttooluse" in event_lower:
        if tool_lower in ("bash", "shell", "terminal"):
            return CRUDClass.Execute
        if tool_lower in ("read", "view", "cat", "head", "tail", "grep"):
            return CRUDClass.Read
        if tool_lower in ("edit", "write", "create"):
            return CRUDClass.Write
        # Default to Read for unknown post-tool events (safer)
        return CRUDClass.Read

    # Default: treat unknown events as Generate (don't scan)
    return CRUDClass.Generate


# ── Risk group constants ──────────────────────────────────────────────────────

_HIGH_RISK_GROUPS = {"secret", "account_number"}
_REDACTABLE_PII_GROUPS = {"private_phone", "private_email", "private_address", "private_url"}
_LOW_RISK_GROUPS = {"private_person", "private_date"}
_BENIGN_LOW_RISK_WORDS = {
    "i",
    "i'd",
    "i'll",
    "i'm",
    "i've",
    "im",
    "it's",
    "it’s",
}


# ── Deterministic regex patterns ─────────────────────────────────────────────

_SSN_RE = re.compile(r'\b\d{3}-\d{2}-\d{4}\b')
_GIT_SHA_RE = re.compile(r'\b[0-9a-f]{40}\b')
_UUID_RE = re.compile(
    r'\b[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}\b',
    re.IGNORECASE,
)
_HEX_HASH_RE = re.compile(r'\b(?=[0-9a-f]*[a-f])[0-9a-f]{16,64}\b')
_PHONE_RE = re.compile(r'(?<!\w)(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\w)')
_EMAIL_RE = re.compile(r'\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', re.IGNORECASE)
_ADDRESS_RE = re.compile(
    r'\b\d{1,6}\s+'
    r'[A-Za-z0-9]+(?:\s+[A-Za-z0-9]+){0,4}\s+'
    r'(?:st|street|rd|road|ave|avenue|blvd|boulevard|dr|drive|ln|lane|ct|court|cir|circle|way|pl|place|trl|trail|pkwy|parkway)\b'
    r'(?:,\s*[A-Za-z][A-Za-z.\'-]+(?:\s+[A-Za-z.\'-]+){0,2})?'
    r'(?:,\s*(?:[A-Z]{2}|[A-Za-z][A-Za-z.\'-]+(?:\s+[A-Za-z.\'-]+){0,2}))?',
    re.IGNORECASE,
)
_PRIVATE_KEY_RE = re.compile(
    r'-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----',
    re.IGNORECASE,
)
_TOKEN_RE = re.compile(r'\b[A-Za-z0-9+/]{32,}={0,2}\b')
_CRED_URL_RE = re.compile(
    r'(?:'
    # Authority credentials: user:pass@host
    r'://[^@/\s]+:[^@/\s]+@'
    r'|'
    # Sensitive query params
    r'(?:[?&#]|%3[Ff]|%26)'
    r'(?:access[_-]?token|auth[_-]?token|api[_-]?key|client[_-]?secret|'
    r'code|key|password|refresh[_-]?token|secret|signature|sig|token)'
    r'(?:=|%3[Dd])'
    r')',
    re.IGNORECASE,
)
_URL_RE = re.compile(r'\bhttps?://[^\s]+', re.IGNORECASE)
_PUBLIC_URL_CONTEXT_RE = re.compile(
    r'(?<!@)\b(?:https?://)?(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}'
    r'(?:/[^\s<>"\']*)?',
    re.IGNORECASE,
)
_SENSITIVE_URL_PARAM_RE = re.compile(
    r'(?:[?&#]|%3[Ff]|%26)'
    r'(?:access[_-]?token|auth[_-]?token|api[_-]?key|client[_-]?secret|'
    r'code|key|password|refresh[_-]?token|secret|signature|sig|token)'
    r'(?:=|%3[Dd])',
    re.IGNORECASE,
)
_WINDOWS_DRIVE_REF_RE = re.compile(r'^\s*[A-Z]:?\s+drive\s*$', re.IGNORECASE)
_WINDOWS_DRIVE_CONTEXT_RE = re.compile(r'\b(?:mounted\s+)?[A-Z]:?\s+drive\b', re.IGNORECASE)
_WINDOWS_PATH_RE = re.compile(r'^\s*[A-Z]:[\\/]', re.IGNORECASE)
_WSL_WINDOWS_MOUNT_PATH_RE = re.compile(r'^\s*/mnt/[a-z]/', re.IGNORECASE)
_GITHUB_REPO_CONTEXT_RE = re.compile(
    r'(?:(?:https?://)?github\.com/|git@github\.com:)'
    r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?'
    r'|(?<![\w.-])[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?![\w.-])',
    re.IGNORECASE,
)
# RFC 1918 private IP URLs (10.x, 172.16-31.x, 192.168.x) — not PII,
# but the NLP model tags them as private_url. Exempt unless they carry
# sensitive query parameters (checked by _span_in_context via allow_sensitive_url=False).
_PRIVATE_IP_URL_CONTEXT_RE = re.compile(
    r'\bhttps?://'
    r'(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    r'|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}'
    r'|192\.168\.\d{1,3}\.\d{1,3}'
    r'|127\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    r'|localhost)'
    r'(?::\d+)?(?:/[^\s<>"\']*)?',
    re.IGNORECASE,
)
_SLASH_COMMAND_RE = re.compile(r'^\s*/[A-Za-z0-9][A-Za-z0-9_:-]*(?:\s|$)')
_SESSION_RESUME_RE = re.compile(
    r'^\s*(?:resume\s+session|codex\s+resume)\s+\S+',
    re.IGNORECASE,
)
_HOME_CONTEXT = re.escape(str(Path.home()))
_LOCAL_PATH_CONTEXT_RE = re.compile(
    r'(?:'
    r'\\\\wsl\.localhost\\[^\\\s]+\\home\\[^\\\s]+\\[^\s<>"\')\]]+'
    r'|'
    rf'{_HOME_CONTEXT}/[^\s<>"\')\]]+'
    r'|'
    r'(?:\./)?(?:specs|\.specify)/[^\s<>"\')\]]+'
    r')',
    re.IGNORECASE,
)

# Allow prefix: user types "1:" to bypass low-risk prompt blocking
ALLOW_PREFIX = "1:"


# ── Deterministic pattern helpers ─────────────────────────────────────────────

def has_ssn(text: str) -> bool:
    """Regex fallback for SSNs — the model sometimes classifies them as private_person."""
    return bool(_SSN_RE.search(text))


def has_address(text: str) -> bool:
    """Regex fallback for street addresses missed by the model detector."""
    return bool(text and _ADDRESS_RE.search(text))


def has_private_key(text: str) -> bool:
    """Detect PEM private key headers."""
    return bool(_PRIVATE_KEY_RE.search(text))


def has_token_like(text: str) -> bool:
    """Detect long hex/base64 strings that look like tokens or API keys."""
    for m in _TOKEN_RE.finditer(text):
        word = m.group(0)
        if _GIT_SHA_RE.fullmatch(word):
            continue
        if len(word) >= 32:
            return True
    return False


def has_credential_url(text: str) -> bool:
    """Detect URLs with embedded credentials or sensitive query parameters."""
    for url_match in _URL_RE.finditer(text):
        url = url_match.group(0)
        if _CRED_URL_RE.search(url):
            return True
    return False


# ── Span-based helpers (model result analysis) ───────────────────────────────

def is_benign_address_span(span: dict, data: dict | None = None) -> bool:
    """Return True for filesystem locations misclassified as private addresses."""
    if span.get("entity_group") != "private_address":
        return False
    word = (span.get("word") or "").strip()
    if not word:
        return False
    return bool(
        _WINDOWS_DRIVE_REF_RE.fullmatch(word)
        or _WINDOWS_PATH_RE.match(word)
        or _WSL_WINDOWS_MOUNT_PATH_RE.match(word)
        or _is_span_in_windows_drive_context(span, data or {})
    )


def is_benign_account_number_span(span: dict) -> bool:
    """Return True for UUIDs and hex hashes misclassified as account numbers.

    Developer tool output is full of UUIDs (decision IDs, correlation tokens)
    and hex digests (SHA-256 prefixes, content hashes) that the NLP model
    flags as ``account_number``.  These are not real account numbers.
    """
    if span.get("entity_group") != "account_number":
        return False
    word = (span.get("word") or "").strip()
    if not word:
        return False
    return bool(_UUID_RE.fullmatch(word) or _HEX_HASH_RE.fullmatch(word))


def _is_span_in_windows_drive_context(span: dict, data: dict) -> bool:
    start = span.get("start")
    end = span.get("end")
    original = data.get("original") or ""
    if not isinstance(start, int) or not isinstance(end, int) or not original:
        return False
    for match in _WINDOWS_DRIVE_CONTEXT_RE.finditer(original):
        if match.start() <= start and end <= match.end():
            return True
    return False


def is_span_in_safe_path(span: dict, data: dict) -> bool:
    """Return True when a detected span is inside a filter-marked filesystem path."""
    start = span.get("start")
    end = span.get("end")
    original = data.get("original") or ""
    if not isinstance(start, int) or not isinstance(end, int):
        return False
    if original:
        span_text = original[start:end]
        start += len(span_text) - len(span_text.lstrip())
        end -= len(span_text) - len(span_text.rstrip())
    for safe_range in data.get("safe_path_ranges", []):
        safe_start = safe_range.get("start")
        safe_end = safe_range.get("end")
        if isinstance(safe_start, int) and isinstance(safe_end, int):
            if safe_start <= start and end <= safe_end:
                return True
    if original and _span_in_trusted_local_path(original, start, end):
        return True
    return False


def _span_in_trusted_local_path(original: str, start: int, end: int) -> bool:
    for match in _LOCAL_PATH_CONTEXT_RE.finditer(original):
        if not (match.start() <= start and end <= match.end()):
            continue
        loc = safe_location_result(match.group(0))
        if loc["is_trusted_root"] and not loc["is_sensitive_file"]:
            return True
    return False


def is_span_in_github_repo_context(span: dict, data: dict) -> bool:
    """Return True when a detected span is part of a GitHub repo identifier."""
    return _span_in_context(span, data, _GITHUB_REPO_CONTEXT_RE, allow_sensitive_url=True)


def is_span_in_benign_public_url_context(span: dict, data: dict) -> bool:
    """Return True when a detected span is part of a public URL without tokens."""
    return _span_in_context(span, data, _PUBLIC_URL_CONTEXT_RE, allow_sensitive_url=False)


def is_span_in_private_ip_url_context(span: dict, data: dict) -> bool:
    """Return True when a detected span is part of a private-IP URL without tokens.

    RFC 1918 addresses (10.x, 172.16-31.x, 192.168.x) and localhost are not
    PII; the NLP model tags them as private_url. Sensitive query parameters
    (tokens, keys, passwords) still block even on private IPs.
    """
    return _span_in_context(span, data, _PRIVATE_IP_URL_CONTEXT_RE, allow_sensitive_url=False)


def _span_in_context(
    span: dict,
    data: dict,
    pattern: re.Pattern[str],
    *,
    allow_sensitive_url: bool,
) -> bool:
    start = span.get("start")
    end = span.get("end")
    original = data.get("original") or ""
    if not isinstance(start, int) or not isinstance(end, int) or not original:
        return False
    span_text = original[start:end]
    start += len(span_text) - len(span_text.lstrip())
    end -= len(span_text) - len(span_text.rstrip())
    for match in pattern.finditer(original):
        if not allow_sensitive_url and _SENSITIVE_URL_PARAM_RE.search(match.group(0)):
            continue
        if match.start() <= start and end <= match.end():
            return True
    return False


def has_high_risk_spans(data: dict, min_score: float = 0.7) -> bool:
    """Return True if the filter result contains high-risk spans above min_score."""
    return any(
        s.get("entity_group") in _HIGH_RISK_GROUPS
        and s.get("score", 0) >= min_score
        and not is_span_in_safe_path(s, data)
        and not is_span_in_github_repo_context(s, data)
        and not is_span_in_benign_public_url_context(s, data)
        and not is_benign_account_number_span(s)
        for s in data.get("spans", [])
    )


def has_redactable_pii(data: dict, text: str = "", min_score: float = 0.7) -> bool:
    """Return True if the filter result contains medium-risk PII."""
    return any(
        s.get("entity_group") in _REDACTABLE_PII_GROUPS
        and s.get("score", 0) >= min_score
        and not is_span_in_safe_path(s, data)
        and not is_span_in_github_repo_context(s, data)
        and not is_span_in_benign_public_url_context(s, data)
        and not is_span_in_private_ip_url_context(s, data)
        and not is_benign_address_span(s, data)
        for s in data.get("spans", [])
    ) or has_address(text)


def has_low_risk_pii(data: dict, min_score: float = 0.7) -> bool:
    """Return True if the filter result contains low-risk PII (names)."""
    return any(
        s.get("entity_group") in _LOW_RISK_GROUPS
        and s.get("score", 0) >= min_score
        and not is_span_in_safe_path(s, data)
        and not is_benign_low_risk_span(s)
        for s in data.get("spans", [])
    )


def is_benign_low_risk_span(span: dict) -> bool:
    """Return True for pronoun/contraction artifacts misclassified as names."""
    word = (span.get("word") or "").strip().lower()
    return span.get("entity_group") == "private_person" and word in _BENIGN_LOW_RISK_WORDS


def has_real_secrets(data: dict, min_score: float = 0.7) -> bool:
    """Like has_high_risk_spans but excludes 40-char git SHAs."""
    for s in data.get("spans", []):
        if s.get("entity_group") not in _HIGH_RISK_GROUPS:
            continue
        if s.get("score", 0) < min_score:
            continue
        if is_span_in_safe_path(s, data):
            continue
        if is_benign_account_number_span(s):
            continue
        if _GIT_SHA_RE.fullmatch(s.get("word", "").strip()):
            continue
        return True
    return False


def low_risk_words(data: dict, min_score: float = 0.7) -> list[str]:
    """Return unique words from low-risk spans."""
    seen: set[str] = set()
    result: list[str] = []
    for s in data.get("spans", []):
        if (
            s.get("entity_group") in _LOW_RISK_GROUPS
            and s.get("score", 0) >= min_score
            and not is_span_in_safe_path(s, data)
            and not is_benign_low_risk_span(s)
        ):
            word = s.get("word", "").strip()
            if word and word not in seen:
                seen.add(word)
                result.append(word)
    return result


# ── Composition: classify() ──────────────────────────────────────────────────

def classify(text: str, filter_result: dict | None = None, scanners: dict | None = None) -> RiskLevel:
    """Compose deterministic patterns + model spans into a final risk level.

    Deterministic patterns are checked first and always win for High risk.
    If ``scanners`` is provided, per-detector findings are recorded under
    their canonical keys (``"secrets"`` for credential findings).
    """
    level = RiskLevel.None_

    # Deterministic High checks
    if has_ssn(text):
        level = max_risk(level, RiskLevel.High)
    if has_private_key(text):
        level = max_risk(level, RiskLevel.High)
    if has_credential_url(text):
        level = max_risk(level, RiskLevel.High)

    # detect-secrets credential scan (local, in-process, never sent over the wire).
    secret_findings = scan_secrets(text or "")
    if secret_findings:
        level = max_risk(level, RiskLevel.High)
        if scanners is not None:
            scanners["secrets"] = {
                "findings": [
                    {"type": f.type, "line_index": f.line_index}
                    for f in secret_findings
                ],
            }

    # Model span analysis (if filter result available)
    if filter_result is not None:
        if has_high_risk_spans(filter_result):
            level = max_risk(level, RiskLevel.High)
        if has_redactable_pii(filter_result, text):
            level = max_risk(level, RiskLevel.Medium)
        if has_low_risk_pii(filter_result):
            level = max_risk(level, RiskLevel.Low)

    # Deterministic Medium checks (run after model to allow model to provide richer data)
    if level < RiskLevel.Medium and has_address(text):
        level = max_risk(level, RiskLevel.Medium)

    return level


# ── Allow-prefix bypass ──────────────────────────────────────────────────────

def is_allow_prefix(text: str) -> bool:
    """Return True if the prompt starts with the allow prefix (1:)."""
    return text.lstrip().startswith(ALLOW_PREFIX)


def strip_allow_prefix(text: str) -> str:
    """Strip the 1: prefix from a prompt."""
    stripped = text.lstrip()
    return stripped[len(ALLOW_PREFIX):].lstrip()


# ── Slash command detection ──────────────────────────────────────────────────

def is_slash_command(prompt: str) -> bool:
    """Return True if the prompt starts with an agent slash command."""
    return bool(_SLASH_COMMAND_RE.match(prompt or ""))


def strip_slash_command(prompt: str) -> str:
    """Remove the leading slash-command token and return any arguments."""
    match = _SLASH_COMMAND_RE.match(prompt or "")
    if not match:
        return prompt
    return prompt[match.end():].lstrip()


# ── Session resume detection ─────────────────────────────────────────────────

def is_session_resume(text: str) -> bool:
    """Return True if the text is a session resume command."""
    return bool(_SESSION_RESUME_RE.match(text or ""))
