"""Trusted operational path detection and sensitive file identification.

Safe-location reads under trusted roots pass without PII-guard interruption
unless the file matches a known sensitive pattern.
"""
from __future__ import annotations

import os
from pathlib import Path
import re

_HOME = str(Path.home())

# Trusted operational roots — read-only inspection of these paths is exempt
# from routine PII scanning.
TRUSTED_ROOTS: list[str] = [
    f"{_HOME}/.codex/",
    f"{_HOME}/.copilot/",
    f"{_HOME}/.claude/",
    f"{_HOME}/.openclaw/",
    f"{_HOME}/.agents/",
    f"{_HOME}/.local/state/",
    f"{_HOME}/agent-tools/",
    f"{_HOME}/privacy_router/",
    f"{_HOME}/docs/",
    f"{_HOME}/.venvs/",
    f"{_HOME}/privacy-filter/",
]

_WSL_UNC_HOME_RE = re.compile(r"^//wsl\.localhost/[^/]+/home/([^/]+)(?=/|$)")

# Common read-only commands whose first positional arg is a file path.
_READ_CMD_RE = re.compile(
    r'^\s*(?:cat|head|tail|less|more|bat|batcat|wc|file|stat|md5sum|sha256sum)'
    r'\s+(?:-[^\s]*\s+)*'       # skip option flags
    r'(["\']?)(/[^\s"\'|;&>]+)\1',  # capture quoted or unquoted absolute path
)
_SPECKIT_DIRS = {"specs", ".specify"}

# Filenames and patterns that are always scanned even under trusted roots
_SENSITIVE_FILENAMES: set[str] = {
    ".env", "credentials", "secret", "token",
    "id_rsa", "id_ed25519", "id_ecdsa",
}

_SENSITIVE_EXTENSIONS: set[str] = {
    ".pem", ".key", ".p12", ".pfx", ".token",
}

_SENSITIVE_DOTENV_RE = re.compile(r'^\.env(\..+)?$')

_SENSITIVE_DIRS: set[str] = {
    ".ssh", ".gnupg", "secrets", "credentials",
}


def is_trusted_read(path: str) -> bool:
    """Return True if path is under a trusted operational root.

    Uses exact prefix matching to prevent path-traversal false positives
    (e.g. /home/user/.codex_backup/ must not match /home/user/.codex/).
    """
    normalized = _normalize_path(path) + "/"
    for root in TRUSTED_ROOTS:
        norm_root = _normalize_path(root) + "/"
        if normalized.startswith(norm_root):
            return True
    if _is_speckit_path(normalized):
        return True
    return False


def _normalize_path(path: str) -> str:
    """Normalize WSL-native and Windows UNC spellings to one comparison form."""
    normalized = os.path.normpath(path.replace("\\", "/"))
    match = _WSL_UNC_HOME_RE.match(normalized)
    if match:
        user = match.group(1)
        prefix = match.group(0)
        return f"/home/{user}" + normalized[len(prefix):]
    return normalized


def _is_speckit_path(normalized_path: str) -> bool:
    parts = normalized_path.strip("/").split("/")
    return any(part in _SPECKIT_DIRS for part in parts)


def is_sensitive_file(path: str) -> bool:
    """Return True if the file matches a known sensitive pattern."""
    basename = os.path.basename(path)
    basename_lower = basename.lower()

    # Exact filename match
    if basename_lower in _SENSITIVE_FILENAMES:
        return True

    # .env and .env.* pattern
    if _SENSITIVE_DOTENV_RE.match(basename_lower):
        return True

    # Extension match
    _, ext = os.path.splitext(basename_lower)
    if ext in _SENSITIVE_EXTENSIONS:
        return True

    # Check if any parent directory is a sensitive directory
    parts = path.replace("\\", "/").split("/")
    for part in parts:
        if part.lower() in _SENSITIVE_DIRS:
            return True

    return False


def safe_location_result(path: str) -> dict:
    """Classify a path for safe-location exemption.

    Returns:
        {
            "is_trusted_root": bool,
            "is_sensitive_file": bool,
            "should_scan": bool  # True unless trusted root AND not sensitive file
        }
    """
    trusted = is_trusted_read(path)
    sensitive = is_sensitive_file(path)
    should_scan = (not trusted) or sensitive
    return {
        "is_trusted_root": trusted,
        "is_sensitive_file": sensitive,
        "should_scan": should_scan,
    }


def extract_path_from_command(command: str) -> str | None:
    """Extract an absolute file path from a common read command.

    Returns the path if the command is a simple read of a single file,
    e.g. ``cat /home/user/.copilot/settings.json``.  Returns None for
    pipes, compound commands, or when no path is recognizable.
    """
    if not command:
        return None
    # Skip compound commands — pipes / chains may transform content
    if any(ch in command for ch in ("|", "&&", "||", ";")):
        return None
    m = _READ_CMD_RE.match(command)
    if m:
        return m.group(2)
    return None
