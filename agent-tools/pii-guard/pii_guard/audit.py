"""Audit log for privacy screening decisions.

Every hook invocation produces one JSONL entry in
``~/.local/state/pii-guard/decisions.jsonl``. Concurrent writers are
serialized with ``fcntl.flock``. The log rotates by size (50 MB threshold,
5 archives kept).

Per-turn correlation: prompt hooks write a small token to
``/tmp/pii-guard-turn-{ppid}.json`` so downstream pre/post-bash hooks in
the same agent turn share a ``decision_id``. ``PII_GUARD_DECISION_ID``
env var overrides the file lookup.

This module never raises out of ``log_decision`` — hooks must not break
on audit I/O.
"""
from __future__ import annotations

import dataclasses
import fcntl
import hashlib
import json
import os
import pathlib
import time
import uuid
from typing import Any


# ── Paths and constants ───────────────────────────────────────────────────────

def _default_audit_log_path() -> pathlib.Path:
    env = os.environ.get("PII_GUARD_AUDIT_LOG")
    if env:
        return pathlib.Path(env)
    return pathlib.Path.home() / ".local" / "state" / "pii-guard" / "decisions.jsonl"


AUDIT_LOG_PATH: pathlib.Path = _default_audit_log_path()
MAX_LOG_BYTES: int = 50 * 1024 * 1024
MAX_ROTATE_FILES: int = 5

_CORRELATION_DIR = pathlib.Path("/tmp")
_CORRELATION_TTL_SECONDS = 5 * 60


# ── AuditEntry ────────────────────────────────────────────────────────────────

@dataclasses.dataclass
class AuditEntry:
    """One immutable record per hook invocation."""

    decision_id: str
    timestamp: float
    agent: str
    hook_event: str
    tool_name: str
    risk_level: str
    action: str
    matched_policy: str
    reason: str
    latency_ms: float
    content_sha256: str
    content_len: int
    scanners: dict
    degraded: bool

    def to_json_line(self) -> str:
        return json.dumps(dataclasses.asdict(self), separators=(",", ":"))


# ── ID + fingerprint helpers ──────────────────────────────────────────────────

def new_decision_id() -> str:
    """Return a fresh UUID4 hex string (32 lowercase chars)."""
    return uuid.uuid4().hex


def content_fingerprint(text: str) -> tuple[str, int]:
    """Return ``(sha256_16hex, len_bytes)`` for the given text.

    Encodes UTF-8 with ``errors='replace'``; the hex prefix is the first
    16 chars of SHA-256.
    """
    data = (text or "").encode("utf-8", errors="replace")
    return hashlib.sha256(data).hexdigest()[:16], len(data)


# ── Correlation token (turn linkage) ──────────────────────────────────────────

def _correlation_path(ppid: int) -> pathlib.Path:
    return _CORRELATION_DIR / f"pii-guard-turn-{ppid}.json"


def write_correlation_token(decision_id: str, ppid: int | None = None) -> None:
    """Write the correlation token used by downstream hooks in the same turn.

    Called by prompt hooks. Never raises.
    """
    try:
        pid = os.getppid() if ppid is None else ppid
        path = _correlation_path(pid)
        payload = {"decision_id": decision_id, "written_at": time.time()}
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload))
        os.replace(tmp, path)
    except Exception:
        pass


def resolve_decision_id(ppid: int | None = None) -> str:
    """Return the correlation decision_id for the current agent turn.

    Priority:
      1. ``PII_GUARD_DECISION_ID`` env var (explicit override).
      2. ``/tmp/pii-guard-turn-{ppid}.json`` if < 5 minutes old.
      3. A fresh UUID4.

    Never raises.
    """
    explicit = os.environ.get("PII_GUARD_DECISION_ID")
    if explicit:
        return explicit
    try:
        pid = os.getppid() if ppid is None else ppid
        path = _correlation_path(pid)
        if path.exists():
            raw = json.loads(path.read_text())
            written_at = float(raw.get("written_at", 0))
            decision_id = raw.get("decision_id")
            if decision_id and (time.time() - written_at) < _CORRELATION_TTL_SECONDS:
                return decision_id
    except Exception:
        pass
    return new_decision_id()


# ── Log writing + rotation ────────────────────────────────────────────────────

def _current_log_path() -> pathlib.Path:
    """Read the path freshly each call so ``PII_GUARD_AUDIT_LOG`` overrides
    set after import time still take effect (matters for tests)."""
    return _default_audit_log_path()


def _rotate_locked(path: pathlib.Path) -> None:
    """Rotate path → .1 → .2 → ... → .N, dropping the oldest. Caller holds
    the lock; this is best-effort and silent on failure."""
    try:
        # Drop oldest if it exists
        oldest = path.with_suffix(path.suffix + f".{MAX_ROTATE_FILES}")
        if oldest.exists():
            try:
                oldest.unlink()
            except Exception:
                pass
        # Shift .N-1 → .N, ..., .1 → .2
        for i in range(MAX_ROTATE_FILES - 1, 0, -1):
            src = path.with_suffix(path.suffix + f".{i}")
            dst = path.with_suffix(path.suffix + f".{i+1}")
            if src.exists():
                try:
                    os.replace(src, dst)
                except Exception:
                    pass
        # Move current → .1
        if path.exists():
            try:
                os.replace(path, path.with_suffix(path.suffix + ".1"))
            except Exception:
                pass
    except Exception:
        pass


def log_decision(entry: AuditEntry) -> None:
    """Append ``entry`` as a JSON line to the audit log.

    Process-safe via ``fcntl.flock(LOCK_EX)``. Rotates when the file exceeds
    ``MAX_LOG_BYTES`` before writing. Never raises.
    """
    try:
        path = _current_log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        line = entry.to_json_line() + "\n"
        # Open for append+ to take an exclusive lock; rotate inside the lock.
        with open(path, "a", encoding="utf-8") as fh:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                # Check size after acquiring lock to avoid two writers rotating.
                try:
                    size = os.path.getsize(path)
                except OSError:
                    size = 0
                if size >= MAX_LOG_BYTES:
                    # Close current handle, rotate, reopen.
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    except Exception:
                        pass
                    fh.close()
                    _rotate_locked(path)
                    with open(path, "a", encoding="utf-8") as fh2:
                        try:
                            fcntl.flock(fh2.fileno(), fcntl.LOCK_EX)
                            fh2.write(line)
                            fh2.flush()
                            os.fsync(fh2.fileno())
                        finally:
                            try:
                                fcntl.flock(fh2.fileno(), fcntl.LOCK_UN)
                            except Exception:
                                pass
                    return
                fh.write(line)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            finally:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except Exception:
                    pass
    except Exception:
        # Never let audit I/O break a hook.
        return


# ── Convenience builder for hook adapters ─────────────────────────────────────

def make_entry(
    *,
    decision_id: str,
    agent: str,
    hook_event: str,
    content: str,
    tool_name: str = "",
    risk_level: str = "None",
    action: str = "allow",
    matched_policy: str = "clean",
    reason: str = "",
    latency_ms: float = 0.0,
    scanners: dict | None = None,
    degraded: bool = False,
    timestamp: float | None = None,
) -> AuditEntry:
    """Build a fully-populated AuditEntry with content fingerprint computed."""
    sha, n = content_fingerprint(content)
    return AuditEntry(
        decision_id=decision_id,
        timestamp=time.time() if timestamp is None else timestamp,
        agent=agent,
        hook_event=hook_event,
        tool_name=tool_name,
        risk_level=risk_level,
        action=action,
        matched_policy=matched_policy,
        reason=reason,
        latency_ms=float(latency_ms),
        content_sha256=sha,
        content_len=n,
        scanners=dict(scanners or {}),
        degraded=bool(degraded),
    )


__all__ = [
    "AUDIT_LOG_PATH",
    "MAX_LOG_BYTES",
    "MAX_ROTATE_FILES",
    "AuditEntry",
    "content_fingerprint",
    "log_decision",
    "make_entry",
    "new_decision_id",
    "resolve_decision_id",
    "write_correlation_token",
]
