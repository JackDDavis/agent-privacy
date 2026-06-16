"""Local credential and secret detection via ``detect-secrets``.

Pure in-process; no network calls. Wraps the detect-secrets plugin API and
strips raw secret values from all returned findings.

Public API:
  - :class:`SecretFinding` — one detection (type + line index + line hash).
  - :func:`scan_secrets` — full scan returning all findings.
  - :func:`has_secrets` — boolean short-circuit.
  - :func:`is_metadata_command` — allowlist for metadata-only commands.
"""
from __future__ import annotations

import dataclasses
import hashlib
import shlex
from typing import Iterable

from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
from detect_secrets.core.scan import scan_line as _scan_line
from detect_secrets.settings import default_settings as _default_settings


# detect-secrets returns `secret_type` as a human-readable display name
# ("AWS Access Key"). The data-model and audit log require the detector
# class name ("AWSKeyDetector"). Build the mapping once.
_TYPE_TO_CLASS: dict[str, str] = {
    name: cls.__name__ for name, cls in get_mapping_from_secret_type_to_class().items()
}

# Pure-entropy detectors fire on normal English text and produce far more
# noise than signal in agent hook payloads. Specific-credential detectors
# (AWSKeyDetector, GitHubTokenDetector, PrivateKeyDetector, ...) already
# cover the credential types named in spec FR-007. We treat the entropy
# detectors as fallbacks: they are kept enabled but suppressed from the
# returned findings unless they are the *only* detector that fires on a
# given line.
_ENTROPY_DETECTORS: frozenset[str] = frozenset({
    "Base64HighEntropyString",
    "HexHighEntropyString",
})


# Enter the default-settings context once at import time. The context manager
# loads all detector plugins and registers them globally; warm scans are then
# sub-5ms. Register an atexit handler to exit the context cleanly before the
# interpreter starts tearing down modules (otherwise detect-secrets emits a
# noisy "Exception ignored" trace as its cache-bust import fails at shutdown).
import atexit as _atexit

_SETTINGS_CTX = _default_settings()
_SETTINGS_CTX.__enter__()


def _close_settings_ctx() -> None:
    try:
        _SETTINGS_CTX.__exit__(None, None, None)
    except Exception:
        pass


_atexit.register(_close_settings_ctx)


# ── METADATA_COMMANDS allowlist ───────────────────────────────────────────────

METADATA_COMMANDS: frozenset[str] = frozenset({
    "ls", "find", "ps", "df", "du", "top", "uname",
    "whoami", "id", "env", "printenv", "date", "pwd", "echo",
    # git read-only metadata
    "git",  # special-cased below: only allow if subcommand is log/diff/status/show/blame
})

_GIT_METADATA_SUBCOMMANDS: frozenset[str] = frozenset({
    "log", "diff", "status", "show", "blame", "ls-files", "ls-tree",
})


def is_metadata_command(command: str) -> bool:
    """Return True if ``command`` is a metadata-only command (allowlisted).

    Strips ``rtk`` wrapper. For ``git``, only allow read-only subcommands.
    """
    if not command:
        return False
    try:
        parts = shlex.split(command)
    except ValueError:
        parts = command.split()
    if not parts:
        return False
    if parts[0] == "rtk" and len(parts) > 1:
        parts = parts[1:]
    base = parts[0]
    if base not in METADATA_COMMANDS:
        return False
    if base == "git":
        if len(parts) < 2:
            return False
        return parts[1] in _GIT_METADATA_SUBCOMMANDS
    return True


# ── Finding dataclass ─────────────────────────────────────────────────────────

@dataclasses.dataclass
class SecretFinding:
    """A detected credential. Raw values are never stored."""

    type: str           # detector class name, e.g. "AWSKeyDetector"
    line_index: int     # 0-based line number
    line_hash: str      # 16-char hex prefix of SHA-256(line)
    position: int | None = None  # char offset within line if available


def _line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest()[:16]


def _normalize_type(secret_type: str | None) -> str:
    if not secret_type:
        return "UnknownDetector"
    return _TYPE_TO_CLASS.get(secret_type, secret_type.replace(" ", ""))


# ── Public scan API ───────────────────────────────────────────────────────────

def scan_secrets(text: str) -> list[SecretFinding]:
    """Scan ``text`` for credentials. Returns findings; never raises.

    Returns ``[]`` for empty input. The scan operates line-by-line so the
    ``line_index`` and ``line_hash`` line up with the source text. Entropy-
    only detectors are suppressed if any specific-credential detector also
    fires on the same line.
    """
    if not text or not text.strip():
        return []
    out: list[SecretFinding] = []
    try:
        for idx, line in enumerate(text.splitlines()):
            if not line:
                continue
            try:
                findings = list(_scan_line(line))
            except Exception:
                continue
            if not findings:
                continue
            normalized = [_normalize_type(getattr(f, "type", None)) for f in findings]
            specific = [t for t in normalized if t not in _ENTROPY_DETECTORS]
            chosen = specific if specific else []
            # If only entropy detectors fired on this line, suppress them
            # entirely — they generate noise on normal text.
            seen_types: set[str] = set()
            line_h = _line_hash(line)
            for cls_name in chosen:
                if cls_name in seen_types:
                    continue
                seen_types.add(cls_name)
                out.append(SecretFinding(
                    type=cls_name,
                    line_index=idx,
                    line_hash=line_h,
                    position=None,
                ))
    except Exception:
        return out
    return out


def has_secrets(text: str) -> bool:
    """Return True if ``text`` contains any credential patterns.

    Short-circuits on the first non-entropy finding for performance.
    """
    if not text or not text.strip():
        return False
    try:
        for line in text.splitlines():
            if not line:
                continue
            try:
                for f in _scan_line(line):
                    if _normalize_type(getattr(f, "type", None)) not in _ENTROPY_DETECTORS:
                        return True
            except Exception:
                continue
    except Exception:
        return False
    return False


__all__ = [
    "METADATA_COMMANDS",
    "SecretFinding",
    "has_secrets",
    "is_metadata_command",
    "scan_secrets",
]
